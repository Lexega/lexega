// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The routines in force on a path and the calls they resolve: each change a
//! statement makes to them, its renames, drops and alters.

use crate::context_fold::bodies::{BodyStatement, Identity, Replaces};
use crate::context_fold::path_state::{
    routines_union, Before, ContextState, PathContext, PathSession, Routines,
};
use crate::context_fold::touches::Leaves;
use crate::context_fold::ScriptContextFold;
use crate::routines::{
    every_param_type, param_types, routine_name, routine_parts_identity, signatures_may_match,
    ParamType,
};
use crate::{ast, dialect, driver, facts, ir, lexer, IdentKey};

/// Where a routine the paths hold is defined: a statement of the script, by
/// its place among the script's routines; SQL text the script runs, by its
/// place among the routines that text defines; another script of the run,
/// in force where this one starts, by its place among those carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum RoutinePlace {
    Script(usize),
    Text(usize),
    Carried(usize),
}

impl RoutinePlace {
    /// Its place among the script's own routines, for one the script defines.
    pub(crate) fn script(self) -> Option<usize> {
        match self {
            Self::Script(place) => Some(place),
            Self::Text(_) | Self::Carried(_) => None,
        }
    }
}

/// The routines a call may run on the paths that reach it, by their places,
/// and whether a path may reach it with none of its name in force
/// ([`ScriptContextFold::resolve_in`]).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct CallResolution {
    pub(crate) routines: std::collections::BTreeSet<RoutinePlace>,
    pub(crate) absent: bool,
}

impl CallResolution {
    /// What either resolution may run.
    pub(super) fn join(&mut self, other: &Self) {
        self.routines.extend(other.routines.iter().copied());
        self.absent |= other.absent;
    }
}

/// Whether `written` names one object surely where the session fills each
/// of `parts` it leaves out: none of those is one the session does not
/// know (`unknown`).
pub(super) fn filled_identity(
    written: &facts::reasoning::TableIdentity,
    unknown: &[ir::SessionPart],
    parts: &[ir::SessionPart],
) -> Identity {
    let filled_unknown = parts.iter().any(|part| {
        let written = match part {
            ir::SessionPart::Database => written.database.is_some(),
            ir::SessionPart::Schema => written.schema.is_some(),
        };
        !written && unknown.contains(part)
    });
    match filled_unknown {
        true => Identity::Partial,
        false => Identity::Complete,
    }
}

/// What a statement does to the routines in force
/// ([`StatementStep::routine_change`]).
#[derive(Debug, Clone)]
pub(super) enum RoutineChange {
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
    /// It drops the routine each target names.
    Drop(Vec<DroppedRoutine>),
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
pub(super) enum RenamedTo {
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
    pub(super) fn of(&self, from: &RoutineName) -> Option<RoutineName> {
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
    pub(super) fn over(&self, from: &RoutineName) -> RoutineName {
        RoutineName {
            database: self.database.clone().or_else(|| from.database.clone()),
            schema: self.schema.clone().or_else(|| from.schema.clone()),
            name: self.name.clone(),
        }
    }
}

/// A routine a `DROP` names ([`RoutineChange::Drop`]).
#[derive(Debug, Clone)]
pub(super) enum DroppedRoutine {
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
/// normalized.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct RoutineName {
    pub(super) database: Option<IdentKey>,
    pub(super) schema: Option<IdentKey>,
    pub(super) name: IdentKey,
}

impl RoutineName {
    pub(super) fn of(identity: &facts::reasoning::TableIdentity) -> Self {
        Self {
            database: identity.database.clone(),
            schema: identity.schema.clone(),
            name: identity.name.clone(),
        }
    }

    pub(super) fn identity(&self) -> facts::reasoning::TableIdentity {
        facts::reasoning::TableIdentity {
            database: self.database.clone(),
            schema: self.schema.clone(),
            name: self.name.clone(),
        }
    }
}

/// A routine in force, by its name as the session at its definition fills
/// it, the types of its parameters where they are written, and whether no
/// part the session filled was one it did not know.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct RoutineKey {
    pub(super) name: RoutineName,
    pub(super) signature: Option<Vec<ParamType>>,
    pub(super) identity: Identity,
}

impl RoutineKey {
    /// Whether a routine of this identity may be the one `name`, of the
    /// parameter types `signature` where written, names.
    pub(super) fn may_be(
        &self,
        name: &facts::reasoning::TableIdentity,
        signature: Option<&[ParamType]>,
    ) -> bool {
        let signatures = match (&self.signature, signature) {
            (Some(own), Some(other)) => signatures_may_match(own, other),
            (Some(_) | None, None) | (None, Some(_)) => true,
        };
        signatures && self.name.identity().partial_match(name)
    }

    /// Whether `name`, named with an identity that is `identity`, of the
    /// parameter types `signature` where written, surely names it.
    pub(super) fn surely_named(
        &self,
        name: &facts::reasoning::TableIdentity,
        identity: Identity,
        signature: Option<&[ParamType]>,
    ) -> bool {
        let signatures = match (&self.signature, signature) {
            (Some(own), Some(other)) => own.as_slice() == other,
            (Some(_) | None, None) => true,
            (None, Some(_)) => false,
        };
        let complete = match (self.identity, identity) {
            (Identity::Complete, Identity::Complete) => true,
            (Identity::Complete | Identity::Partial, Identity::Partial)
            | (Identity::Partial, Identity::Complete) => false,
        };
        complete && signatures && self.name.identity() == *name
    }
}

/// The definitions in force under one routine identity on the paths to a
/// point, by their places among the routines, and whether a path may hold
/// none ([`PathContext::routines`]).
#[derive(Debug, Clone, PartialEq)]
pub(super) struct InForce {
    pub(super) routines: Routines,
    pub(super) absent: bool,
    /// The definitions of the same object these replaced (`CREATE OR
    /// REPLACE` of the identity), through its renames: what binds the
    /// object, not its name, runs `routines` now.
    pub(super) replaced: Routines,
}

impl InForce {
    /// Whether one of `objects`, places a binding took, is this object.
    pub(super) fn holds_any(&self, objects: &std::collections::BTreeSet<RoutinePlace>) -> bool {
        self.routines
            .iter()
            .chain(self.replaced.iter())
            .any(|place| objects.contains(place))
    }
}

/// What either path holds of a routine identity: on a path that holds
/// none, it may be absent.
pub(super) fn joined_in_force(a: Option<&InForce>, b: Option<&InForce>) -> Option<InForce> {
    match (a, b) {
        (Some(a), Some(b)) => Some(InForce {
            routines: routines_union(&a.routines, &b.routines),
            absent: a.absent || b.absent,
            replaced: routines_union(&a.replaced, &b.replaced),
        }),
        (Some(one), None) | (None, Some(one)) => Some(InForce {
            routines: std::sync::Arc::clone(&one.routines),
            absent: true,
            replaced: std::sync::Arc::clone(&one.replaced),
        }),
        (None, None) => None,
    }
}

/// The statements holding a routine's body that a path ran, by where each
/// starts ([`PathContext::owners`]).
type Ran = im::OrdMap<u32, std::sync::Arc<PathSession>>;

/// The routines a walk's settled steps put in force where they run, not
/// where a body is read where it is defined, each with what a path to the
/// step ran ([`Ran`]): where a body read where it is defined may run, the
/// routines a call in it may run besides those in force at the call
/// ([`ScriptContextFold::resolve_in`]).
#[derive(Debug, Clone, Default)]
pub(super) struct LaterRoutines {
    /// By the last part of the name each is put in force under.
    named: std::collections::BTreeMap<IdentKey, Vec<PutInForce>>,
}

/// A routine a step put in force under `key` ([`LaterRoutines`]).
#[derive(Debug, Clone)]
struct PutInForce {
    key: RoutineKey,
    place: RoutinePlace,
    ran: Ran,
}

impl LaterRoutines {
    /// Those `states` show: of each statement a path runs, the definitions
    /// its end holds that its start did not, with what a path to its start
    /// ran.
    pub(super) fn of(states: &driver::PathStates<ContextState>) -> Self {
        let mut out = Self::default();
        for at in states.positions() {
            let Some(recorded) = states.recorded(at).filter(|recorded| !recorded.assumed) else {
                continue;
            };
            let (Some(before), Some(after)) =
                (recorded.before.0.as_ref(), recorded.after.0.as_ref())
            else {
                continue;
            };
            match before.before {
                Before::Seen => {}
                // A body read where it is defined runs nowhere here.
                Before::NotSeen => continue,
            }
            for change in before.routines.diff(&after.routines) {
                let (key, now, was) = match change {
                    im::ordmap::DiffItem::Add(key, now) => (key, now, None),
                    im::ordmap::DiffItem::Update {
                        old: (_, was),
                        new: (key, now),
                    } => (key, now, Some(was)),
                    im::ordmap::DiffItem::Remove(..) => continue,
                };
                for place in now.routines.iter() {
                    if was.is_some_and(|was| was.routines.contains(place)) {
                        continue;
                    }
                    out.named
                        .entry(key.name.name.clone())
                        .or_default()
                        .push(PutInForce {
                            key: key.clone(),
                            place: *place,
                            ran: before.owners.clone(),
                        });
                }
            }
        }
        out
    }

    /// The places of those a call of `name` may run in a body whose
    /// outermost definition read where it is defined starts at `defined`:
    /// each put in force under a name `name` may be, on a path that ran
    /// that definition; on any path where the definition is not known.
    pub(super) fn places<'a>(
        &'a self,
        defined: Option<u32>,
        name: &'a facts::reasoning::TableIdentity,
    ) -> impl Iterator<Item = RoutinePlace> + 'a {
        let after = move |ran: &Ran| defined.is_none_or(|start| ran.contains_key(&start));
        self.named
            .get(&name.name)
            .into_iter()
            .flatten()
            .filter(move |put| after(&put.ran) && put.key.may_be(name, None))
            .map(|put| put.place)
    }
}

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
pub(super) fn dropped_routines(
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
    Some(RoutineChange::Drop(dropped))
}

/// What an `ALTER PROCEDURE` or `ALTER FUNCTION` changes of the routine it
/// names, as written: its name, its schema, or its rights.
pub(super) enum AlterRead {
    Name(lexer::token::Span),
    Schema(lexer::token::Span),
    /// `EXECUTE AS`: what its runs leave their callers from then on.
    Rights(Leaves),
}

/// The change `alter` makes to the routine named at `name`, of the
/// signature written at `signature` with its arguments `params` where read.
pub(super) fn altered_routine(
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

impl ScriptContextFold {
    /// The name `written` in a statement at `start` where the paths hold
    /// `before` qualifies to, and its identity.
    pub(super) fn routine_named_in(
        &self,
        before: &PathContext,
        written: &facts::reasoning::TableIdentity,
        start: u32,
    ) -> (facts::reasoning::TableIdentity, Identity) {
        let unknown = self.unknown_in(&before.session, &before.owners, start);
        let parts = [ir::SessionPart::Database, ir::SessionPart::Schema];
        (
            self.qualified_in(before, written, start),
            filled_identity(written, &unknown, &parts),
        )
    }

    /// The script's routines a call of `written`, in the statement at step
    /// `at`, which starts at `start`, where the paths hold `before`, may run:
    /// each in force that its name may name, and, in a body read where it
    /// is defined, which runs wherever its definition may be in force, each
    /// of `later` that may be in force there. It may run none unless one in
    /// force surely answers it.
    pub(super) fn resolve_in(
        &self,
        before: &PathContext,
        written: &facts::reasoning::TableIdentity,
        start: u32,
        at: usize,
        later: &LaterRoutines,
    ) -> CallResolution {
        let (name, identity) = self.routine_named_in(before, written, start);
        let mut resolution = CallResolution {
            routines: std::collections::BTreeSet::new(),
            absent: true,
        };
        for (key, entry) in before.routines.iter() {
            if !key.may_be(&name, None) {
                continue;
            }
            resolution.routines.extend(entry.routines.iter().copied());
            if !entry.absent && key.surely_named(&name, identity, None) {
                resolution.absent = false;
            }
        }
        // Read where it is defined, it runs those the script shows in force
        // there, and those a statement after its definition puts in force
        // under its name.
        match before.before {
            Before::Seen => {}
            Before::NotSeen => {
                let defined = self.outermost_definition(at);
                resolution.routines.extend(later.places(defined, &name));
            }
        }
        resolution
    }
}
