// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The columns and keys of a relation a statement makes, and the table it is
//! made from (`LIKE`, `CLONE`, a stream's table).

use crate::relations::effects::MadeTable;
use crate::{ast, catalog, dialect, facts, ir, lexer, IdentKey};

/// The table the name `written` writes, `server.database.schema.name`
/// read from the right; `None` for a name of no part.
pub(crate) fn written_table_name(written: &str) -> Option<crate::context::node_metadata::TableRef> {
    let parts = ir::lower_ddl::split_qualified(written.trim());
    let mut parts = parts.into_iter().rev();
    let name = parts.next().filter(|name| !name.is_empty())?;
    let mut table = crate::context::node_metadata::TableRef::new(name);
    table.schema = parts.next();
    table.db = parts.next();
    table.server = parts.next();
    Some(table)
}

/// The table reference a DDL target names, its parts as written, where
/// they are written.
pub(super) fn ddl_target_table(
    target: &ir::ddl_plan::DdlTarget,
) -> crate::context::node_metadata::TableRef {
    crate::context::node_metadata::TableRef {
        server: None,
        db: target.db.clone(),
        schema: target.schema.clone(),
        name: target.name.clone(),
        span: Some(target.span),
        unknown: None,
    }
}

/// The table or view `stream` is on, as written.
pub(super) fn streamed_table(
    stream: &ast::AstCreateStream,
    sql: &str,
) -> Option<crate::context::node_metadata::TableRef> {
    let target = ir::lower_ddl::target_from(stream.source_name_span?, sql)?;
    Some(ddl_target_table(&target))
}

/// The table `stmt`, a `CREATE TABLE … CLONE`, copies.
pub(super) fn cloned_table(
    stmt: &ast::AstStmt,
    sql: &str,
) -> Option<crate::context::node_metadata::TableRef> {
    let ast::AstStmt::CreateTable(table) = stmt else {
        return None;
    };
    let target = ir::lower_ddl::target_from_name(table.clone_source.as_ref()?, sql)?;
    Some(ddl_target_table(&target))
}

/// The table whose columns the table `made`, made by a statement of `sql`,
/// has under their names: the source of a clone it names.
pub(super) fn clone_source(
    made: MadeTable<'_>,
    sql: &str,
) -> Option<crate::context::node_metadata::TableRef> {
    match made {
        MadeTable::Create(table) => match table.variant {
            ast::AstCreateTableVariant::Clone => table
                .clone_source
                .as_ref()
                .and_then(|source| ir::lower_ddl::target_from_name(source, sql))
                .map(|source| ddl_target_table(&source)),
            ast::AstCreateTableVariant::Copy
            | ast::AstCreateTableVariant::FromArchive
            | ast::AstCreateTableVariant::FromSnapshotSet
            | ast::AstCreateTableVariant::Plain
            | ast::AstCreateTableVariant::Like
            | ast::AstCreateTableVariant::Ctas
            | ast::AstCreateTableVariant::UsingTemplate => None,
        },
        MadeTable::Cache | MadeTable::Snapshot => None,
    }
}

/// What a select item writes of its column's name
/// ([`query_output_columns`]).
enum ItemName {
    /// The name, as written: the item's alias, or the column it reads bare.
    Written(String),
    /// A star: each column it gives is named as the column it reads.
    Star,
    /// No name: an alias written as a string, or any other item.
    Unwritten,
}

/// The span of `item`, a select item, and what it writes of its column's
/// name. `None` for an item a template writes.
fn item_name(
    item: &ast::ProjectionItem,
    sql: &str,
    dialect: &dyn dialect::Dialect,
) -> Option<(lexer::token::Span, ItemName)> {
    let ast::ProjectionItemKind::SelectItem(item) = &item.kind else {
        return None;
    };
    let star = matches!(
        item.expr,
        ast::AstExpr::UnqualifiedStar { .. }
            | ast::AstExpr::QualifiedStar { .. }
            | ast::AstExpr::QualifiedStarFromExpr { .. }
    );
    if star {
        return Some((item.span, ItemName::Star));
    }
    let written = || {
        if item.assign_target.is_some() {
            return None;
        }
        let name = match (
            item.alias.as_ref().and_then(ast::AstSelectAlias::name),
            &item.expr,
        ) {
            (Some(alias), _) => alias,
            (None, ast::AstExpr::Ident { column_ref, .. }) => &column_ref.name,
            (None, _) => return None,
        };
        if name.templated.is_some() || name.kind != ast::AstIdentifierKind::Name {
            return None;
        }
        let written = ir::utils::slice_span(sql, name.span)?;
        // An alias written as a string (`AS 'x'`) names the column by its
        // value, not as a name is written.
        let as_string = ir::normalize::normalize_string_name(written, dialect)
            != dialect::normalize_identifier_as(written, dialect::NameKind::Column);
        (!as_string).then(|| written.to_string())
    };
    let name = written().map_or(ItemName::Unwritten, ItemName::Written);
    Some((item.span, name))
}

/// A relation's query as the statement holding it lowers, with what
/// lowering learned of the catalog, and the reasoning over the statement
/// where a provider gives it.
pub(super) struct LoweredBody<'p> {
    pub(super) body: &'p ir::RelPlan,
    pub(super) known: &'p ir::IndexedCatalogContext,
    pub(super) bindings: &'p ir::BindingTable,
    pub(super) reasoning: Option<&'p dyn facts::reasoning::QueryReasoning>,
}

/// A column a relation's query gives: its name, the tags of the
/// catalogued column an item reads bare, and what reasoning found of its
/// value. A column the select list names no way is named by its item's
/// text, which no name a reader writes matches.
struct QueryColumn {
    name: Option<catalog::CatalogIdent>,
    tags: Vec<catalog::CatalogTag>,
    value: catalog::MadeValue,
}

/// The columns a relation's query gives: by position, then those it lists
/// at positions it does not know.
pub(super) struct QueryColumns {
    columns: Vec<QueryColumn>,
    /// How many of `columns`, from the first, are at their positions.
    placed: usize,
    /// Whether columns the query does not list may follow.
    open: bool,
}

/// The columns a statement gives the relation it creates
/// ([`declared_columns`]).
pub(super) struct DeclaredColumns {
    pub(super) columns: Vec<catalog::MadeColumn>,
    /// Whether they are every column a reader can name.
    pub(super) every: bool,
    /// Whether they are in the relation's order, where they are every one.
    pub(super) in_order: bool,
}

/// The name, as written, a star of `items` gives by `RENAME` to the column
/// it renames to `alias`.
fn renamed_as(
    items: &[ir::ProjectItem],
    alias: &IdentKey,
    sql: &str,
) -> Option<catalog::CatalogIdent> {
    items.iter().find_map(|item| {
        let ir::ProjectItem::Star(star) = item else {
            return None;
        };
        let rename = star.rename.iter().find(|rename| rename.to == *alias)?;
        let written = ir::utils::slice_span(sql, rename.to_span)?;
        Some(catalog::CatalogIdent::from_name(written))
    })
}

/// The column a star of `items` replaces by the item with output `output`,
/// where its `REPLACE` gives that item: the entry lowering left reading
/// the item's output.
fn replaced(items: &[ir::ProjectItem], output: ir::ColumnId) -> Option<&IdentKey> {
    items.iter().find_map(|item| {
        let ir::ProjectItem::Star(star) = item else {
            return None;
        };
        star.replace.iter().find_map(|entry| {
            let ir::ScalarExpr::Column { column, .. } = &entry.expr else {
                return None;
            };
            (*column == output).then_some(&entry.column)
        })
    })
}

/// `tag`, a column tag as a catalog context names it (one qualified name
/// and a value), as a catalog tag: the qualified name split back into its
/// database, schema and name at its last two dots.
fn catalog_tag(tag: &ir::TagRef) -> catalog::CatalogTag {
    let mut parts = tag.qualified_name.rsplitn(3, '.');
    let tag_name = parts.next().unwrap_or_default().to_string();
    let tag_schema = parts.next().map(str::to_string);
    let tag_database = parts.next().map(str::to_string);
    catalog::CatalogTag {
        tag_database,
        tag_schema,
        tag_name,
        tag_value: tag.value.clone(),
    }
}

/// The columns `query` returns, by position, named as the select list
/// names them (of a set operation, its first branch's): an item's alias or
/// the column an item that is a bare column reads, as written; each column
/// a star gives, named as its source names it or as the star's `RENAME`
/// names it; any other item by its text. `lowered` places them and gives
/// each its tags; where it is missing, the names the items write, carrying
/// no tag, and no name for any other item. `None` where a select list does
/// not name them by position, and without `lowered` for a star.
pub(super) fn query_output_columns<'c>(
    query: &ast::AstStmt,
    sql: &str,
    lowered: Option<LoweredBody<'_>>,
    source: &dyn Fn(&crate::context::node_metadata::TableRef) -> Option<&'c catalog::CatalogTable>,
) -> Option<QueryColumns> {
    let mut first = query;
    while let ast::AstStmt::SetSelect(set) = first {
        first = &set.left;
    }
    let ast::AstStmt::Select(select) = first else {
        return None;
    };
    if select.projection.exclude.is_some() {
        return None;
    }
    let dialect = ir::normalize::dialect_in_force();
    let written: Vec<(lexer::token::Span, ItemName)> = match &select.projection.kind {
        ast::AstProjectionKind::Star(_) => vec![(select.projection.span, ItemName::Star)],
        ast::AstProjectionKind::Columns(items) => items
            .iter()
            .map(|item| item_name(item, sql, dialect.as_ref()))
            .collect::<Option<_>>()?,
    };
    let Some(lowered) = lowered else {
        let columns = written
            .into_iter()
            .map(|(_, name)| match name {
                ItemName::Written(name) => Some(QueryColumn {
                    name: Some(catalog::CatalogIdent::from_name(name)),
                    tags: Vec::new(),
                    value: catalog::MadeValue::default(),
                }),
                ItemName::Unwritten => Some(QueryColumn {
                    name: None,
                    tags: Vec::new(),
                    value: catalog::MadeValue::default(),
                }),
                ItemName::Star => None,
            })
            .collect::<Option<Vec<_>>>()?;
        return Some(QueryColumns {
            placed: columns.len(),
            columns,
            open: false,
        });
    };
    let (input, items) = lowered.body.naming_select_at_root()?;
    let (placed, rest) = ir::schema::positioned_items(items);
    let outputs = lowered.body.positional_columns();
    // A first branch that places fewer columns than its set operation has
    // names those it places.
    let open = !outputs.lists_every_column() || placed.len() < outputs.known.len();
    // The items the naming select lists without placing name the columns
    // the query lists without placing, in the same order.
    let listed_items = match rest {
        ir::schema::Unplaced::Listed(listed) => listed,
        ir::schema::Unplaced::Nothing | ir::schema::Unplaced::Open => Vec::new(),
    };
    let at_positions = outputs.known.len().min(placed.len());
    // The column of a table `source` finds that `item` reads bare.
    let read = |item: &ir::ProjectExpr| -> Option<&'c catalog::CatalogColumn> {
        let ir::ScalarExpr::Column { column, .. } = item.as_written(input) else {
            return None;
        };
        let (table, key) = lowered.known.column_origin(*column)?;
        // A position has no catalog name.
        let name = key.name()?;
        source(table)?
            .columns
            .iter()
            .find(|held| IdentKey::new_as(&held.name.name, dialect::NameKind::Column) == *name)
    };
    let columns = outputs
        .columns()
        .zip(placed.iter().chain(&listed_items))
        .map(|(output, index)| {
            let ir::ProjectItem::Expr(item) = items.get(*index)? else {
                return None;
            };
            // The text lowering names the item's column by: its expression's,
            // or the name a star gives it.
            let text = || {
                lowered
                    .bindings
                    .get(item.output)
                    .map(|binding| catalog::CatalogIdent::from_name(binding.display_name.clone()))
            };
            // A star's column of no table (a join's merged column, a
            // reference's, a function's) as lowering names it: a merged
            // column by its folded name, spelled to read back as it.
            let of_no_table = || {
                let ir::ScalarExpr::Column { column, .. } = item.as_written(input) else {
                    return None;
                };
                let display = &lowered.bindings.get(item.output)?.display_name;
                let name = match &lowered.bindings.get(*column)?.origin {
                    ir::ColumnOrigin::Table { .. } | ir::ColumnOrigin::Unattributed { .. } => None,
                    ir::ColumnOrigin::Merged { .. } => {
                        ir::lower::written_as(&IdentKey::from_normalized(display.clone()))
                    }
                    ir::ColumnOrigin::Computed { .. }
                    | ir::ColumnOrigin::SetOp { .. }
                    | ir::ColumnOrigin::OuterRef { .. }
                    | ir::ColumnOrigin::RecursiveRef { .. } => Some(display.clone()),
                };
                name.map(catalog::CatalogIdent::from_name)
            };
            let name = match written.iter().find(|(span, _)| *span == item.span) {
                Some((_, ItemName::Written(name))) => Some(catalog::CatalogIdent::from_name(name)),
                // A column a star renames is named as its `RENAME` writes it,
                // one it replaces as the column its `REPLACE` entry replaces
                // (spelled as lowering names the item where the two agree),
                // whatever the replacement reads; a table's column the
                // catalog does not name has no name known.
                Some((_, ItemName::Star)) => match &item.alias {
                    Some(alias) => renamed_as(items, alias, sql).or_else(text),
                    None => match replaced(items, item.output) {
                        Some(column) => text()
                            .filter(|name| {
                                IdentKey::new_as(&name.name, dialect::NameKind::Column) == *column
                            })
                            .or_else(|| Some(catalog::CatalogIdent::from_name(column.as_str()))),
                        None => read(item)
                            .map(|held| held.name.clone())
                            .or_else(of_no_table),
                    },
                },
                Some((_, ItemName::Unwritten)) | None => text(),
            };
            let tags = read(item).map(|held| held.tags.clone()).unwrap_or_default();
            let value = lowered
                .reasoning
                .map(|reasoning| made_value(reasoning, lowered.body, output))
                .unwrap_or_default();
            Some(QueryColumn { name, tags, value })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(QueryColumns {
        placed: at_positions.min(columns.len()),
        columns,
        open,
    })
}

/// The columns of a table another is made `LIKE`.
pub(super) struct LikeColumns {
    pub(super) columns: Vec<catalog::CatalogColumn>,
    /// Whether they are every column it has.
    pub(super) every: bool,
    /// Whether they are in its order.
    pub(super) in_order: bool,
}

/// The columns of the primary key the table constraints of `table` declare,
/// each normalized.
fn declared_primary_key(table: &ast::AstCreateTable, sql: &str) -> Vec<IdentKey> {
    declared_keys(table, sql)
        .into_iter()
        .filter(|key| matches!(key.kind, catalog::CatalogConstraintKind::PrimaryKey))
        .flat_map(|key| key.columns)
        .map(|column| IdentKey::new_as(&column.name, ir::normalize::NameKind::Column))
        .collect()
}

/// The keys `table` declares: each column's own `PRIMARY KEY`, `UNIQUE` or
/// `REFERENCES`, and each `PRIMARY KEY (…)`, `UNIQUE (…)` or `FOREIGN KEY`
/// of its table constraints; each column named as written.
pub(super) fn declared_keys(
    table: &ast::AstCreateTable,
    sql: &str,
) -> Vec<catalog::CatalogConstraint> {
    let mut keys = Vec::new();
    for column in &table.columns {
        keys.extend(column_reference(
            column.foreign_key.as_ref(),
            column.name_span,
            sql,
        ));
        let (Some(kind), Some(name)) = (column.key, column.name_span) else {
            continue;
        };
        let Some(name) = ir::utils::slice_span(sql, name) else {
            continue;
        };
        let kind = match kind {
            ast::AstColumnKey::PrimaryKey => catalog::CatalogConstraintKind::PrimaryKey,
            ast::AstColumnKey::Unique => catalog::CatalogConstraintKind::Unique,
        };
        keys.push(catalog_key(kind, None, vec![name.to_string()]));
    }
    keys.extend(
        table
            .constraints
            .iter()
            .filter_map(|constraint| constraint.details.as_ref())
            .filter_map(|details| constraint_key(details, sql)),
    );
    keys
}

/// The keys `alter` adds: each `ADD [CONSTRAINT name] PRIMARY KEY (…)`,
/// `UNIQUE … (…)` or `FOREIGN KEY (…)`, and each added column's own
/// `REFERENCES`, each column named as written.
pub(super) fn added_keys(alter: &ast::AstAlterTable, sql: &str) -> Vec<catalog::CatalogConstraint> {
    alter
        .actions
        .iter()
        .flat_map(|action| match &action.kind {
            ast::AstAlterTableActionKind::AddConstraint {
                details: Some(details),
                ..
            } => constraint_key(details, sql).into_iter().collect(),
            ast::AstAlterTableActionKind::AddColumn { columns, .. } => columns
                .iter()
                .filter_map(|column| {
                    column_reference(column.foreign_key.as_ref(), column.name_span, sql)
                })
                .collect(),
            ast::AstAlterTableActionKind::AddConstraint { details: None, .. }
            | ast::AstAlterTableActionKind::RenameTo { .. }
            | ast::AstAlterTableActionKind::RenameColumn { .. }
            | ast::AstAlterTableActionKind::ChangeColumn { .. }
            | ast::AstAlterTableActionKind::SwapWith { .. }
            | ast::AstAlterTableActionKind::DropColumn { .. }
            | ast::AstAlterTableActionKind::AlterColumn { .. }
            | ast::AstAlterTableActionKind::AlterColumnList { .. }
            | ast::AstAlterTableActionKind::DropConstraint { .. }
            | ast::AstAlterTableActionKind::ClusterBy { .. }
            | ast::AstAlterTableActionKind::DropClusteringKey { .. }
            | ast::AstAlterTableActionKind::SuspendRecluster { .. }
            | ast::AstAlterTableActionKind::ResumeRecluster { .. }
            | ast::AstAlterTableActionKind::Set { .. }
            | ast::AstAlterTableActionKind::Unset { .. }
            | ast::AstAlterTableActionKind::AddRowAccessPolicy(_)
            | ast::AstAlterTableActionKind::DropRowAccessPolicy { .. }
            | ast::AstAlterTableActionKind::DropAllRowAccessPolicies { .. }
            | ast::AstAlterTableActionKind::SetRowFilter { .. }
            | ast::AstAlterTableActionKind::DropRowFilter { .. }
            | ast::AstAlterTableActionKind::SetAggregationPolicy { .. }
            | ast::AstAlterTableActionKind::UnsetAggregationPolicy { .. }
            | ast::AstAlterTableActionKind::SetJoinPolicy { .. }
            | ast::AstAlterTableActionKind::UnsetJoinPolicy { .. }
            | ast::AstAlterTableActionKind::SetColumnMaskingPolicy(_)
            | ast::AstAlterTableActionKind::UnsetColumnMaskingPolicy { .. }
            | ast::AstAlterTableActionKind::SetColumnMask { .. }
            | ast::AstAlterTableActionKind::AddColumnMasked { .. }
            | ast::AstAlterTableActionKind::DropColumnMask { .. }
            | ast::AstAlterTableActionKind::SetColumnProjectionPolicy(_)
            | ast::AstAlterTableActionKind::UnsetColumnProjectionPolicy { .. }
            | ast::AstAlterTableActionKind::SetTag { .. }
            | ast::AstAlterTableActionKind::UnsetTag { .. }
            | ast::AstAlterTableActionKind::SetColumnTag { .. }
            | ast::AstAlterTableActionKind::UnsetColumnTag { .. }
            | ast::AstAlterTableActionKind::AddSearchOptimization { .. }
            | ast::AstAlterTableActionKind::DropSearchOptimization { .. }
            | ast::AstAlterTableActionKind::SetDataMetricSchedule { .. }
            | ast::AstAlterTableActionKind::UnsetDataMetricSchedule { .. }
            | ast::AstAlterTableActionKind::AddDataMetricFunction { .. }
            | ast::AstAlterTableActionKind::DropDataMetricFunction { .. }
            | ast::AstAlterTableActionKind::AddStorageLifecyclePolicy { .. }
            | ast::AstAlterTableActionKind::DropStorageLifecyclePolicy { .. }
            | ast::AstAlterTableActionKind::SetOptions { .. }
            | ast::AstAlterTableActionKind::SetDefaultCollate { .. }
            | ast::AstAlterTableActionKind::DropPrimaryKey { .. }
            | ast::AstAlterTableActionKind::AlterColumnSetOptions { .. }
            | ast::AstAlterTableActionKind::AlterColumnDropNotNull { .. }
            | ast::AstAlterTableActionKind::AlterColumnSetDataType { .. }
            | ast::AstAlterTableActionKind::AlterColumnSetDefault { .. }
            | ast::AstAlterTableActionKind::AlterColumnDropDefault { .. }
            | ast::AstAlterTableActionKind::SetTblProperties { .. }
            | ast::AstAlterTableActionKind::UnsetTblProperties { .. }
            | ast::AstAlterTableActionKind::RowLevelSecurity { .. }
            | ast::AstAlterTableActionKind::OwnerTo { .. }
            | ast::AstAlterTableActionKind::SetSchema { .. }
            | ast::AstAlterTableActionKind::AttachPartition { .. }
            | ast::AstAlterTableActionKind::DetachPartition { .. }
            | ast::AstAlterTableActionKind::SwitchTo { .. }
            | ast::AstAlterTableActionKind::GovernanceSpan { .. }
            | ast::AstAlterTableActionKind::Unknown { .. }
            | ast::AstAlterTableActionKind::NamedAction { .. } => Vec::new(),
        })
        .collect()
}

/// A key of `kind` named `name` on `columns`, each as written.
fn catalog_key(
    kind: catalog::CatalogConstraintKind,
    name: Option<String>,
    columns: Vec<String>,
) -> catalog::CatalogConstraint {
    catalog::CatalogConstraint {
        kind,
        name,
        columns: columns
            .into_iter()
            .map(catalog::CatalogIdent::from_name)
            .collect(),
        ref_table: None,
        ref_columns: Vec::new(),
        enforced: None,
        rely: None,
    }
}

/// The foreign key a column's own `REFERENCES`, `foreign_key`, declares of
/// it, the column named at `name` as written.
fn column_reference(
    foreign_key: Option<&ast::AstConstraintDetails>,
    name: Option<lexer::token::Span>,
    sql: &str,
) -> Option<catalog::CatalogConstraint> {
    let mut key = constraint_key(foreign_key?, sql)?;
    if key.columns.is_empty() {
        let name = ir::utils::slice_span(sql, name?)?;
        key.columns = vec![catalog::CatalogIdent::from_name(name.to_string())];
    }
    Some(key)
}

/// The key a table constraint declares, its columns as written; `None`
/// where a column's name is not read.
fn constraint_key(
    details: &ast::AstConstraintDetails,
    sql: &str,
) -> Option<catalog::CatalogConstraint> {
    let (kind, columns, references) = match &details.kind {
        ast::AstConstraintKind::PrimaryKey { columns } => {
            (catalog::CatalogConstraintKind::PrimaryKey, columns, None)
        }
        ast::AstConstraintKind::Unique { columns } => {
            (catalog::CatalogConstraintKind::Unique, columns, None)
        }
        // Kept by its name, which a drop meets, with the table it
        // references as written ([`catalog::ScriptRelations::referenced_in`]).
        ast::AstConstraintKind::ForeignKey {
            columns,
            references_table,
            ..
        } => (
            catalog::CatalogConstraintKind::ForeignKey,
            columns,
            ir::lower_ddl::target_from_name(references_table, sql),
        ),
        // An expectation declares no key.
        ast::AstConstraintKind::Expect { .. } => return None,
    };
    let named: Vec<String> = columns
        .iter()
        .map(|span| ir::utils::slice_span(sql, *span).map(str::to_string))
        .collect::<Option<_>>()?;
    let name = details
        .name
        .and_then(|name| ir::utils::slice_span(sql, name))
        .map(str::to_string);
    let part = |part: Option<String>| catalog::CatalogIdent::from_name(part.unwrap_or_default());
    Some(catalog::CatalogConstraint {
        ref_table: references.map(|target| catalog::CatalogObjectName {
            database: part(target.db),
            schema: part(target.schema),
            name: catalog::CatalogIdent::from_name(target.name),
        }),
        ..catalog_key(kind, name, named)
    })
}

/// What `reasoning` finds of the value of `output`, an output column of
/// `relation`, as a column of a relation made from it.
pub(super) fn made_value(
    reasoning: &dyn facts::reasoning::QueryReasoning,
    relation: &ir::RelPlan,
    output: ir::ColumnId,
) -> catalog::MadeValue {
    use facts::catalog::Nullability;
    let site = facts::reasoning::ReadSite {
        node: relation,
        at: facts::reasoning::ReadAt::Output,
    };
    catalog::MadeValue {
        tags: reasoning
            .output_catalog_tags(output)
            .iter()
            .map(catalog_tag)
            .collect(),
        exposure: match reasoning.output_value_exposure(output) {
            facts::catalog::ValueExposure::Value => None,
            held @ (facts::catalog::ValueExposure::Digest
            | facts::catalog::ValueExposure::Cardinality
            | facts::catalog::ValueExposure::Derived) => Some(held),
        },
        constraints: reasoning.output_constraints(relation, output),
        nullable: match reasoning.nullability(site, output) {
            Nullability::CatalogNullable | Nullability::DerivedNullable { .. } => Some(true),
            Nullability::CatalogNonNullable
            | Nullability::DerivedNonNullable { .. }
            | Nullability::FilteredNonNullable => Some(false),
            Nullability::Unknown => None,
        },
        unique: reasoning.output_unique(relation, output),
    }
}

/// The columns the relation `stmt` creates has, in order, each named as
/// written: its column list, unless another table gives it columns too
/// or, under `meaning`, the list is added beside the query's columns,
/// each column carrying the tags its tag clause gives it and, over a
/// query, the tags of the query's column at its position, and, where
/// `meaning` reads a shorter list as naming the first columns, the
/// query's other columns after them; without a list, the columns its
/// query gives (`query_columns`, [`query_output_columns`]), every one a
/// reader can name where the query places all of them. A tag the statement writes is placed by `session`
/// ([`catalog::tag_in_session`]). A column declared `NOT NULL` or a
/// primary key holds no NULL. A table made `LIKE` another has the columns
/// `like_columns` gives of it, and every one of them where it says so,
/// before those it lists. `None` where the statement names none of them.
pub(super) fn declared_columns(
    stmt: &ast::AstStmt,
    sql: &str,
    meaning: dialect::SyntaxMeaning,
    session: &ir::SessionContext,
    query_columns: &dyn Fn(&ast::AstStmt) -> Option<QueryColumns>,
    like_columns: &dyn Fn(&ast::AstObjectRef) -> Option<LikeColumns>,
) -> Option<DeclaredColumns> {
    // `column`, a column of a relation's query, as a column of the relation.
    fn made(column: QueryColumn) -> Option<catalog::MadeColumn> {
        Some(catalog::MadeColumn {
            column: catalog::CatalogColumn {
                name: column.name?,
                data_type: None,
                nullable: None,
                tags: column.tags,
            },
            written: Vec::new(),
            value: column.value,
        })
    }
    // The columns `listed` names, as written, where each is written, each
    // carrying its own tags and those of the query's column at its
    // position, where the query places as many as are listed; under
    // `shorter`, a list naming fewer columns names the query's first and
    // the others keep the query's names. A column its own tag clause tags
    // holds the value those tags label.
    fn listed<'n>(
        sql: &str,
        session: &ir::SessionContext,
        shorter: dialect::ShorterColumnList,
        listed: impl ExactSizeIterator<Item = (Option<lexer::token::Span>, &'n [ast::AstTagRef], bool)>,
        query: Option<QueryColumns>,
    ) -> Option<DeclaredColumns> {
        let count = listed.len();
        let names_the_first = match shorter {
            dialect::ShorterColumnList::NamesTheFirst => true,
            dialect::ShorterColumnList::NotStated => false,
        };
        // Only a column the query places is the one at a listed position.
        let (by_position, rest, every) = match query {
            Some(mut query) if !query.open && query.columns.len() == count => {
                query.columns.truncate(query.placed);
                (query.columns, Vec::new(), true)
            }
            Some(query)
                if names_the_first
                    && query.columns.len() >= count
                    && query.placed == query.columns.len() =>
            {
                let mut by_position = query.columns;
                let rest = by_position.split_off(count);
                let every = !query.open && rest.iter().all(|column| column.name.is_some());
                (by_position, rest, every)
            }
            // Columns the query names may follow the listed ones, or sit at
            // positions it does not know: the positions it places give
            // their tags.
            Some(mut query)
                if names_the_first && (query.open || query.placed < query.columns.len()) =>
            {
                query.columns.truncate(query.placed);
                (query.columns, Vec::new(), false)
            }
            Some(_) | None => (Vec::new(), Vec::new(), true),
        };
        let mut by_position = by_position.into_iter();
        let mut columns: Vec<catalog::MadeColumn> = listed
            .map(|(name, tags, not_null)| {
                let column = by_position.next();
                let name = ir::utils::slice_span(sql, name?)?;
                let mut tags: Vec<catalog::CatalogTag> = ir::lower_ddl::written_tags(tags, sql)
                    .iter()
                    .map(|tag| catalog::tag_in_session(tag, session))
                    .collect();
                let written = tags.clone();
                let mut value = catalog::MadeValue::default();
                if let Some(column) = column {
                    tags.extend(column.tags);
                    value = column.value;
                    if !written.is_empty() {
                        value.exposure = None;
                    }
                }
                let mut column = catalog::made_column(name, tags);
                if not_null {
                    column.nullable = Some(false);
                }
                Some(catalog::MadeColumn {
                    column,
                    written,
                    value,
                })
            })
            .collect::<Option<_>>()?;
        columns.extend(rest.into_iter().filter_map(made));
        Some(DeclaredColumns {
            columns,
            every,
            in_order: true,
        })
    }
    // The columns `listed` names beside those of `query`
    // ([`dialect::TypedCreateAs::AddsColumns`]): each listed name the
    // query has no column of is a column of its own, before the query's
    // columns, carrying its own tags; one the query has a column of is
    // that column, carrying its own tags too.
    fn beside<'n>(
        sql: &str,
        session: &ir::SessionContext,
        listed: impl Iterator<Item = (Option<lexer::token::Span>, &'n [ast::AstTagRef], bool)>,
        query: Option<QueryColumns>,
    ) -> Option<DeclaredColumns> {
        let key = |name: &str| IdentKey::new_as(name, ir::normalize::NameKind::Column);
        let mut query = query.map(named);
        let mut own = Vec::new();
        for (name, tags, not_null) in listed {
            let name = ir::utils::slice_span(sql, name?)?;
            let written: Vec<catalog::CatalogTag> = ir::lower_ddl::written_tags(tags, sql)
                .iter()
                .map(|tag| catalog::tag_in_session(tag, session))
                .collect();
            let of_query = query.as_mut().and_then(|query| {
                query
                    .columns
                    .iter_mut()
                    .find(|column| key(&column.column.name.name) == key(name))
            });
            match of_query {
                Some(column) => {
                    if !written.is_empty() {
                        column.value.exposure = None;
                    }
                    if not_null {
                        column.column.nullable = Some(false);
                    }
                    column.column.tags.extend(written.iter().cloned());
                    column.written.extend(written);
                }
                None => {
                    let mut column = catalog::made_column(name, written.clone());
                    if not_null {
                        column.nullable = Some(false);
                    }
                    own.push(catalog::MadeColumn {
                        column,
                        written,
                        value: catalog::MadeValue::default(),
                    });
                }
            }
        }
        let (columns, every, in_order) = match query {
            Some(query) => {
                own.extend(query.columns);
                (own, query.every, query.in_order)
            }
            None => (own, false, false),
        };
        Some(DeclaredColumns {
            columns,
            every,
            in_order,
        })
    }
    // The columns of `query`: every column a reader can name, where the
    // query lists and names all of them; in its order where it places
    // them all.
    fn named(query: QueryColumns) -> DeclaredColumns {
        let every = !query.open && query.columns.iter().all(|column| column.name.is_some());
        let in_order = query.placed == query.columns.len();
        let columns = query.columns.into_iter().filter_map(made).collect();
        DeclaredColumns {
            columns,
            every,
            in_order,
        }
    }
    if let ast::AstStmt::CreateTable(table) = stmt {
        let query = || match &table.ctas_query {
            Some(Ok(query)) => query_columns(query),
            Some(Err(_)) | None => None,
        };
        let given_elsewhere = table.clone_source.is_some()
            || table.copy_source.is_some()
            || table.partition_of.is_some()
            || !table.inherits.is_empty();
        if given_elsewhere {
            return None;
        }
        let primary = declared_primary_key(table, sql);
        let columns = table.columns.iter().map(|column| {
            let not_null = column.not_null
                || matches!(column.key, Some(ast::AstColumnKey::PrimaryKey))
                || column.name_span.is_some_and(|name| {
                    ir::utils::slice_span(sql, name).is_some_and(|name| {
                        primary.contains(&IdentKey::new_as(name, ir::normalize::NameKind::Column))
                    })
                });
            (column.name_span, column.tags.as_slice(), not_null)
        });
        // The columns of each table it is made like, then those it lists.
        let like: Vec<&ast::AstObjectRef> = table
            .like_source
            .iter()
            .chain(table.like_elements.iter().map(|item| &item.table))
            .collect();
        if !like.is_empty() {
            let mut made = Vec::new();
            let mut every = true;
            let mut in_order = true;
            for source in like {
                let LikeColumns {
                    columns,
                    every: all,
                    in_order: ordered,
                } = like_columns(source)?;
                every &= all;
                in_order &= ordered;
                made.extend(columns.into_iter().map(|column| catalog::MadeColumn {
                    column,
                    written: Vec::new(),
                    value: catalog::MadeValue::default(),
                }));
            }
            if table.columns_span.is_some() {
                let own = listed(
                    sql,
                    session,
                    dialect::ShorterColumnList::NotStated,
                    columns,
                    None,
                )?;
                made.extend(own.columns);
            }
            return Some(DeclaredColumns {
                columns: made,
                every,
                in_order,
            });
        }
        if table.columns_span.is_none() {
            return query().map(named);
        }
        if table.ctas_query.is_some()
            && meaning.typed_create_as == dialect::TypedCreateAs::AddsColumns
        {
            return beside(sql, session, columns, query());
        }
        return listed(sql, session, meaning.shorter_column_list, columns, query());
    }
    if let ast::AstStmt::CreateView(view) = stmt {
        let query = || match &view.query {
            Some(Ok(query)) => query_columns(query),
            Some(Err(_)) | None => None,
        };
        if view.columns_span.is_none() && view.column_list_id.is_none() {
            return query().map(named);
        }
        let columns = view
            .columns
            .iter()
            .map(|column| (Some(column.name_span), column.tags.as_slice(), false));
        return listed(sql, session, meaning.shorter_column_list, columns, query());
    }
    None
}
