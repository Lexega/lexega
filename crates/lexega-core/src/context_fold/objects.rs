// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a statement does to the objects the fold follows: a network rule's
//! mode, a table's properties, a principal's name, a table variable and a
//! prepared statement.

use crate::context_fold::variables::variable_key;
use crate::dynamic_bodies::{bound_values, BindKey};
use crate::families::ddl_family::{ddl_family, TableFamily};
use crate::relations::effects::{procedure_rename, ProcedureRename};
use crate::{ast, dialect, facts, ir, lexer, IdentKey};

/// What a statement of a script does to the `MODE` of the network rule it
/// names.
#[derive(Debug, Clone)]
pub struct NetworkRuleEvent {
    /// The rule, each part as written, normalized.
    pub name: facts::reasoning::TableIdentity,
    /// Where its name is written.
    pub at: lexer::token::Span,
    pub left: NetworkRuleLeft,
}

/// What a statement leaves a network rule as ([`NetworkRuleEvent`]).
#[derive(Debug, Clone, PartialEq)]
pub enum NetworkRuleLeft {
    /// Standing, with this `MODE`.
    Mode(String),
    /// `CREATE … IF NOT EXISTS`: standing with this `MODE` where it did not
    /// stand before, else as it was.
    IfAbsent(String),
    /// Dropped.
    Dropped,
    /// Not known: paths that leave it unlike, a statement that may name it
    /// and may not, a routine run that may change it.
    Unsettled,
}

impl NetworkRuleEvent {
    /// What `stmt` does to the `MODE` of the network rule it names; `None`
    /// for a statement that names none, or leaves its `MODE` as it is.
    pub(super) fn of(stmt: &ast::AstStmt, sql: &str) -> Option<Self> {
        let plan = if let ast::AstStmt::CreateNetworkRule(s) = stmt {
            ir::lower_create_network_rule_to_network_rule_plan(s, sql)
        } else if let ast::AstStmt::AlterNetworkRule(s) = stmt {
            ir::lower_alter_network_rule_to_network_rule_plan(s, sql)
        } else if let ast::AstStmt::Drop(s) = stmt {
            let ast::AstObjectKind::NetworkRule = s.object_kind else {
                return None;
            };
            ir::lower_drop_network_rule_to_network_rule_plan(s, sql)
        } else {
            return None;
        };
        let changed = match plan.action {
            ir::NetworkRuleAction::Create => plan.mode_given().map(|given| {
                let mode = given.mode().to_string();
                match plan.options.disposition {
                    ir::CreateDisposition::IfNotExists => NetworkRuleLeft::IfAbsent(mode),
                    ir::CreateDisposition::Create
                    | ir::CreateDisposition::OrReplace
                    | ir::CreateDisposition::OrAlter
                    | ir::CreateDisposition::OrRefresh
                    | ir::CreateDisposition::Alter => NetworkRuleLeft::Mode(mode),
                }
            }),
            ir::NetworkRuleAction::Alter => plan
                .mode_given()
                .map(|given| NetworkRuleLeft::Mode(given.mode().to_string())),
            ir::NetworkRuleAction::Drop => Some(NetworkRuleLeft::Dropped),
        }?;
        let target = plan.target.as_ref()?;
        Some(Self {
            name: network_rule_identity(target)?,
            at: target.span,
            left: changed,
        })
    }
}

/// What a top-level statement does to the properties of a table.
#[derive(Debug, Clone)]
pub struct PropertyChange {
    pub table: ir::TableTarget,
    pub change: PropertyChangeKind,
}

#[derive(Debug, Clone)]
pub enum PropertyChangeKind {
    /// A `CREATE TABLE` that replaces any table of its name: its own
    /// properties, none of those before.
    Replace(Vec<facts::SettingFacts>),
    /// Properties set or removed, the others kept: `ALTER TABLE … SET |
    /// UNSET TBLPROPERTIES`, and a `CREATE TABLE` that may leave a table
    /// of its name as it is.
    Update(Vec<facts::SettingFacts>),
    /// `DROP TABLE`: none left.
    Clear,
    /// A rename: the properties move to `to`.
    Rename { to: ir::TableTarget },
    /// A swap: each table has the other's.
    Swap { with: ir::TableTarget },
}

impl PropertyChange {
    /// Record what `stmt`, a statement of `sql` read under `dialect`, does
    /// to a table's properties and name (a rename, `SET SCHEMA`, T-SQL
    /// `ALTER SCHEMA … TRANSFER` and `sp_rename`), the table it maintains,
    /// and what it does to the tables a schema or a database holds
    /// ([`crate::relations::namespace_change`], each part its names omit
    /// not filled).
    pub(super) fn read(
        stmt: &ast::AstStmt,
        sql: &str,
        dialect: &dyn dialect::Dialect,
        changes: &mut Vec<PropertyChange>,
        maintained: &mut std::collections::BTreeMap<(u32, u32), ir::TableTarget>,
        namespaces: &mut Vec<crate::catalog::NamespaceChange>,
    ) {
        let span = stmt.span();
        // `sp_rename` of a table moves it.
        match stmt.run() {
            Some(ast::AstRun::Exec(exec)) => {
                match procedure_rename(exec, sql) {
                    Some(ProcedureRename::Table { from, to }) => changes.push(PropertyChange {
                        table: table_target(&from),
                        change: PropertyChangeKind::Rename {
                            to: table_target(&to),
                        },
                    }),
                    // A column's new name moves no property; which table one
                    // not read renames is not known.
                    Some(ProcedureRename::Column { .. } | ProcedureRename::Unread { .. })
                    | None => {}
                }
                return;
            }
            Some(
                ast::AstRun::Text(_)
                | ast::AstRun::Call(_)
                | ast::AstRun::Prepare(_)
                | ast::AstRun::Prepared(_)
                | ast::AstRun::QueryRows(_)
                | ast::AstRun::File(_),
            )
            | None => {}
        }
        // T-SQL `ALTER SCHEMA s TRANSFER [OBJECT ::] t`: the table moves
        // into `s`.
        if let Some(ast::AstSchemaStatement::Alter(alter)) = stmt.schema_statement() {
            if let Some((entity, securable_span)) = alter.transferred() {
                let object = entity.is_none_or(|entity| match entity.kind {
                    ast::AstSchemaTransferEntityKind::Object => true,
                    ast::AstSchemaTransferEntityKind::Type
                    | ast::AstSchemaTransferEntityKind::XmlSchemaCollection => false,
                });
                let schema = ir::utils::slice_span(sql, alter.name_span).map(str::trim);
                if let (true, Some(schema)) = (object, schema) {
                    let from = ir::table_plan::target_from_span(sql, securable_span);
                    let to = ir::TableTarget {
                        schema: Some(schema.to_string()),
                        span: alter.name_span,
                        ..from.clone()
                    };
                    changes.push(PropertyChange {
                        table: from,
                        change: PropertyChangeKind::Rename { to },
                    });
                }
                return;
            }
        }
        let family = ddl_family(stmt, sql, &[]);
        if family.may_change_a_namespace() {
            let plan = crate::context_fold::hooks::lowered_ddl(stmt, sql, dialect);
            if let Some(plan) = plan.filter(ir::lower_ddl::changes_a_namespace) {
                // The hooks the namespace's tables hold go with it; no
                // dialect whose `RESTRICT` reads foreign keys has hooks.
                namespaces.extend(crate::relations::namespace_change(
                    &plan,
                    &ir::SessionContext::default(),
                    dialect,
                    &|_| false,
                ));
            }
            return;
        }
        let plan = match family.of_a_table() {
            Some(TableFamily::Changes(plan)) => plan,
            Some(TableFamily::Maintains(target)) => {
                if let Some(target) = target {
                    maintained.insert((span.start, span.end), target);
                }
                return;
            }
            None => return,
        };
        let properties = || {
            plan.properties
                .iter()
                .map(facts::extract::project_table_property)
                .collect::<Vec<_>>()
        };
        let mut push =
            |table: ir::TableTarget, change| changes.push(PropertyChange { table, change });
        if let ir::TableAction::Rename = plan.action {
            for pair in &plan.renames {
                push(
                    pair.from.clone(),
                    PropertyChangeKind::Rename {
                        to: pair.to.clone(),
                    },
                );
            }
            return;
        }
        let Some(table) = plan.target.clone() else {
            return;
        };
        let change = match plan.action {
            ir::TableAction::Create => Some(match plan.options.disposition {
                ir::CreateDisposition::Create | ir::CreateDisposition::OrReplace => {
                    PropertyChangeKind::Replace(properties())
                }
                ir::CreateDisposition::IfNotExists
                | ir::CreateDisposition::OrAlter
                | ir::CreateDisposition::Alter
                | ir::CreateDisposition::OrRefresh => PropertyChangeKind::Update(properties()),
            }),
            ir::TableAction::Alter => {
                (!plan.properties.is_empty()).then(|| PropertyChangeKind::Update(properties()))
            }
            ir::TableAction::Drop => Some(PropertyChangeKind::Clear),
            ir::TableAction::Rename
            | ir::TableAction::Truncate
            | ir::TableAction::DropAllRowAccessPolicies => None,
        };
        if let Some(change) = change {
            push(table.clone(), change);
        }
        // `ALTER TABLE … RENAME TO <name>` and `SET SCHEMA <schema>`, after
        // what else it changes.
        for action in stmt.altered_table().iter().flat_map(|alter| &alter.actions) {
            let change = match action.kind.table_move() {
                Some(ast::AstTableMove::To(name)) => PropertyChangeKind::Rename {
                    to: ir::table_plan::target_from_span(sql, name),
                },
                Some(ast::AstTableMove::IntoSchema(schema)) => {
                    let Some(written) = ir::utils::slice_span(sql, schema) else {
                        continue;
                    };
                    PropertyChangeKind::Rename {
                        to: ir::TableTarget {
                            schema: Some(written.trim().to_string()),
                            span: schema,
                            ..table.clone()
                        },
                    }
                }
                Some(ast::AstTableMove::With(other)) => PropertyChangeKind::Swap {
                    with: ir::table_plan::target_from_span(sql, other),
                },
                None => continue,
            };
            push(table.clone(), change);
        }
    }
}

/// The table `target` names, as written.
fn table_target(target: &ir::ddl_plan::DdlTarget) -> ir::TableTarget {
    ir::TableTarget {
        name: target.name.clone(),
        schema: target.schema.clone(),
        db: target.db.clone(),
        span: target.span,
        temporary: false,
    }
}

/// What a statement of a script makes of the name of a principal.
#[derive(Debug, Clone)]
pub struct PrincipalEvent {
    /// The namespace the name is in.
    pub(crate) namespace: ir::privilege_plan::PrincipalNamespace,
    /// The name, as the dialect compares a principal's ([`principal_key`]).
    pub(crate) name: IdentKey,
    /// The principal the name stands for after the statement; `None` where
    /// the statement drops it, or makes it only where no principal of the
    /// name stands.
    pub(crate) left: Option<ir::privilege_plan::CreatedPrincipal>,
    /// Where its name is written.
    pub(crate) at: lexer::token::Span,
}

impl PrincipalEvent {
    /// What `stmt` makes of the names of the principals it creates, renames
    /// or drops: a user, a role or an application role, of the database; a
    /// login or a server role, of the server.
    pub(crate) fn of(stmt: &ast::AstStmt, sql: &str) -> Vec<Self> {
        use ast::types::{AstPrincipalStatement as Statement, PrincipalKind as Kind};
        use ir::privilege_plan::CreatedPrincipal as Created;
        let principal = |kind: Kind, server_scope: bool| match kind {
            Kind::User => Some(Created::User),
            Kind::Role if server_scope => Some(Created::ServerRole),
            Kind::Role => Some(Created::Role),
            Kind::ApplicationRole => Some(Created::ApplicationRole),
            Kind::Login => Some(Created::Login),
            Kind::Group | Kind::DatabaseRole => None,
        };
        // The kind it is about, and each name with the principal it stands
        // for after.
        type Names = Vec<(lexer::token::Span, Option<Created>)>;
        let (kind, names): (Option<Created>, Names) = match stmt.principal() {
            Some(Statement::Create(create)) => {
                let kind = principal(create.principal_kind, create.server_scope);
                let left = kind.filter(|_| !create.if_not_exists);
                (kind, vec![(create.name_span, left)])
            }
            Some(Statement::Alter(alter)) => {
                let kind = principal(alter.principal_kind, alter.server_scope);
                let renamed = alter.renamed_to.map(|new_name| (new_name, kind));
                let old = renamed.map(|_| (alter.name_span, None));
                (kind, old.into_iter().chain(renamed).collect())
            }
            Some(Statement::Drop(drop)) => (
                principal(drop.principal_kind, drop.server_scope),
                drop.names.iter().map(|&name| (name, None)).collect(),
            ),
            None => (None, Vec::new()),
        };
        let Some(kind) = kind else {
            return Vec::new();
        };
        names
            .into_iter()
            .filter_map(|(name, left)| {
                Some(Self {
                    namespace: kind.namespace(),
                    name: principal_key(sql, name)?,
                    left,
                    at: name,
                })
            })
            .collect()
    }
}

/// The principal named at `span` of `sql`, its last part as the dialect
/// compares a principal's name.
pub fn principal_key(sql: &str, span: lexer::token::Span) -> Option<IdentKey> {
    let written = ir::utils::slice_span(sql, span)?.trim();
    let last = ir::lower_ddl::split_qualified(written).pop()?;
    Some(IdentKey::new_as(&last, dialect::NameKind::Principal))
}

/// The network rule `target` names, each part as written, normalized.
pub fn network_rule_identity(
    target: &ir::NetworkRuleTarget,
) -> Option<facts::reasoning::TableIdentity> {
    let parts = ir::lower_ddl::split_qualified(&target.name);
    let (name, qualifiers) = parts.split_last()?;
    let mut qualifiers = qualifiers.iter().rev().map(String::as_str);
    let schema = qualifiers.next();
    let database = qualifiers.next();
    Some(facts::reasoning::TableIdentity::from_components(
        database, schema, name,
    ))
}

/// A table variable a script declares.
#[derive(Debug, Clone)]
pub struct DeclaredTable {
    /// Where the batch it lives in starts.
    pub(super) batch: u32,
    /// Where its declaration starts.
    pub(super) at: u32,
    pub(super) name: IdentKey,
    /// Its columns' names, in order.
    pub(super) columns: Vec<String>,
}

/// A statement a script prepares (`PREPARE name …`), and the values each
/// `EXECUTE name` after it, before the name is prepared again, binds.
#[derive(Debug, Clone)]
pub struct PreparedStatement {
    pub(super) name: IdentKey,
    /// The `PREPARE`.
    pub(super) statement: lexer::token::Span,
    /// The text prepared: the statement PostgreSQL's `PREPARE … AS` holds,
    /// or the expression MySQL's `PREPARE … FROM` runs.
    pub(super) text: lexer::token::Span,
    /// The values each execution binds, in order, by where each is written.
    pub(super) executions: Vec<Vec<(Option<IdentKey>, lexer::token::Span)>>,
}

impl PreparedStatement {
    /// Record what `stmt`, a statement of `sql`, prepares or binds.
    pub(super) fn read(stmt: &ast::AstStmt, sql: &str, prepared: &mut Vec<PreparedStatement>) {
        if let ast::AstStmt::PgPrepare(prepare) = stmt {
            let Some(name) = variable_key(&prepare.name, sql) else {
                return;
            };
            let text = match prepare.from_expr.as_deref() {
                Some(from) => from.span(),
                None => prepare.body.span(),
            };
            prepared.push(PreparedStatement {
                name,
                statement: prepare.span,
                text,
                executions: Vec::new(),
            });
        } else if let ast::AstStmt::PgExecute(execute) = stmt {
            let Some(name) = variable_key(&execute.name, sql) else {
                return;
            };
            if let Some(statement) = prepared.iter_mut().rev().find(|p| p.name == name) {
                statement.executions.push(bound_values(stmt, sql));
            }
        }
    }

    /// Where each value an execution binds to the placeholder written at
    /// `reference` in the text this statement prepares is written, `sql`
    /// read under `dialect` ([`BindKey`]); `None` where `reference` is no
    /// placeholder of that text.
    pub(super) fn bound_at(
        &self,
        sql: &str,
        dialect: &dyn dialect::Dialect,
        reference: lexer::token::Span,
    ) -> Option<Vec<lexer::token::Span>> {
        if !(self.text.start <= reference.start && reference.end <= self.text.end) {
            return None;
        }
        let text = sql.get(self.text.start as usize..self.text.end as usize)?;
        let tokens = crate::ir::normalize::tokenize_in_force(text, dialect).tokens;
        let at = lexer::token::Span {
            start: reference.start - self.text.start,
            end: reference.end - self.text.start,
        };
        let bind = BindKey::at(text, &tokens, at)?;
        Some(
            self.executions
                .iter()
                .filter_map(|values| bind.bound(values))
                .collect(),
        )
    }
}
