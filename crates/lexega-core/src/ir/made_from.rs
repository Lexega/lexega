// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Where the values of a relation a script made come from, carried from the
//! statement that wrote them to the statements that read it.

use std::collections::HashSet;
use std::sync::Arc;

use super::catalog_context::IndexedCatalogContext;
use super::column::{BindingTable, ColumnId, ColumnName};
use super::expression_fact::ScanIndex;
use super::plan::RelPlan;
use crate::context::node_metadata::{IdentKey, TableKey, TableRef};
use crate::facts::catalog::LineageHopKind;
use crate::facts::reasoning::QueryReasoning;

/// A column by its name: what a value is drawn from. Two are one where their
/// names are one; a clone shares them.
#[derive(Debug, Clone)]
pub struct DrawnColumn(Arc<Drawn>);

#[derive(Debug)]
struct Drawn {
    table: Option<TableRef>,
    /// `table` is a user's table function.
    of_function: bool,
    name: ColumnName,
    /// Both names as they compare.
    key: (Option<TableKey>, IdentKey),
}

impl DrawnColumn {
    pub fn new(table: Option<TableRef>, name: ColumnName) -> Self {
        let key = (table.as_ref().map(TableKey::of), name.key());
        Self(Arc::new(Drawn {
            table,
            of_function: false,
            name,
            key,
        }))
    }

    /// A column of the user's table function `function`.
    pub fn of_function(function: TableRef, name: ColumnName) -> Self {
        let key = (Some(TableKey::of(&function)), name.key());
        Self(Arc::new(Drawn {
            table: Some(function),
            of_function: true,
            name,
            key,
        }))
    }

    /// Whether [`Self::table`] is a user's table function.
    pub fn is_of_function(&self) -> bool {
        self.0.of_function
    }

    /// Its table, as the statement that read it finds it. `None` where no
    /// source is known to hold the column. A user's table function is its
    /// columns' table.
    pub fn table(&self) -> Option<&TableRef> {
        self.0.table.as_ref()
    }

    pub fn name(&self) -> &ColumnName {
        &self.0.name
    }

    /// Whether `other`, the same column, reads as this one does too: its
    /// names written alike, as much known of its table.
    fn reads_as(&self, other: &Self) -> bool {
        let table = match (&self.0.table, &other.0.table) {
            (Some(own), Some(other)) => own.reads_as(other),
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
        };
        Arc::ptr_eq(&self.0, &other.0)
            || table && self.0.of_function == other.0.of_function && self.0.name == other.0.name
    }
}

impl PartialEq for DrawnColumn {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || self.0.key == other.0.key
    }
}

impl Eq for DrawnColumn {}

impl std::hash::Hash for DrawnColumn {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.key.hash(state);
    }
}

/// The column a made column is, unchanged, and the queries it was read
/// through, the outermost first.
#[derive(Debug, Clone, PartialEq)]
pub struct SameColumn {
    pub column: DrawnColumn,
    pub hops: Vec<(LineageHopKind, Option<String>)>,
}

/// Where the values of a column of a relation a script made come from. Two
/// are equal where nothing read of them differs, how a column's table is
/// written included.
#[derive(Debug, Clone)]
pub struct MadeFrom {
    /// The columns they are drawn from, each once.
    pub drawn: Arc<[DrawnColumn]>,
    /// The columns the statements that gave them read, each once: a column
    /// of a view or a table the script made by its own name.
    pub read: Arc<[DrawnColumn]>,
    /// Whether the column may hold values that came from none of them: rows
    /// it had before, or rows of values not known.
    pub itself: bool,
    /// The column it is, where the query that made it hands one on.
    pub is: Option<Arc<SameColumn>>,
    /// Whether `drawn` is every column they are drawn from: not where rows
    /// or a value not known are among them.
    pub complete: bool,
}

impl PartialEq for MadeFrom {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            drawn,
            read,
            itself,
            is,
            complete,
        } = self;
        let columns = |own: &Arc<[DrawnColumn]>, other: &Arc<[DrawnColumn]>| {
            let each = || own.iter().zip(other.iter()).all(|(a, b)| a.reads_as(b));
            Arc::ptr_eq(own, other) || own.len() == other.len() && each()
        };
        let is = match (is, &other.is) {
            (Some(own), Some(other)) => {
                own.hops == other.hops && own.column.reads_as(&other.column)
            }
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
        };
        is && *itself == other.itself
            && *complete == other.complete
            && columns(drawn, &other.drawn)
            && columns(read, &other.read)
    }
}

impl MadeFrom {
    /// Of a column of a relation that holds no row.
    pub fn nothing() -> Self {
        Self {
            drawn: Arc::from([]),
            read: Arc::from([]),
            itself: false,
            is: None,
            complete: true,
        }
    }

    /// Of a column that holds the values of `held`, else its own, and values
    /// not known beside them.
    pub fn beside_unknown(held: Option<&Self>) -> Self {
        Self {
            drawn: held.map_or_else(|| Arc::from([]), |held| held.drawn.clone()),
            read: held.map_or_else(|| Arc::from([]), |held| held.read.clone()),
            itself: true,
            is: None,
            complete: false,
        }
    }

    /// These values taken from a row the columns `picked` is drawn from
    /// pick.
    pub fn picked_by(self, picked: &Self) -> Self {
        Self {
            drawn: joined(&self.drawn, &picked.drawn),
            read: joined(&self.read, &picked.read),
            complete: self.complete && picked.complete,
            ..self
        }
    }

    /// Of a column that holds the values of `held` and of `other` too; no
    /// record is of a column whose values are its own.
    pub fn both(held: Option<&Self>, other: Option<&Self>) -> Option<Self> {
        let (held, other) = match (held, other) {
            (None, None) => return None,
            (Some(known), None) | (None, Some(known)) => {
                return Some(Self {
                    itself: true,
                    is: None,
                    ..known.clone()
                })
            }
            (Some(held), Some(other)) => (held, other),
        };
        Some(Self {
            drawn: joined(&held.drawn, &other.drawn),
            read: joined(&held.read, &other.read),
            itself: held.itself || other.itself,
            is: (held.is == other.is).then(|| held.is.clone()).flatten(),
            complete: held.complete && other.complete,
        })
    }
}

/// The columns of a trigger's table that a column read of the rows its body
/// names is: `NEW.email` of a trigger on `customers` is `customers.email`.
#[derive(Debug, Clone)]
pub struct ColumnOfRows {
    pub columns: Vec<DrawnColumn>,
    /// Whether `columns` is all of them: a whole row of a table whose columns
    /// are not listed has others.
    pub complete: bool,
}

/// How a relation a script made holds its columns' values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MadeAs {
    /// A table that outlives the script: its columns are places of their own.
    #[default]
    Table,
    /// A temporary table: its values are the script's on their way.
    TemporaryTable,
    View,
    MaterializedView,
    /// A variable: its value is the script's on its way.
    Variable,
}

/// The columns of `one`, then those `other` alone holds.
fn joined(one: &Arc<[DrawnColumn]>, other: &Arc<[DrawnColumn]>) -> Arc<[DrawnColumn]> {
    if Arc::ptr_eq(one, other) || other.is_empty() {
        return one.clone();
    }
    let held: HashSet<&DrawnColumn> = one.iter().collect();
    let more: Vec<&DrawnColumn> = other
        .iter()
        .filter(|column| !held.contains(column))
        .collect();
    match more.is_empty() {
        true => one.clone(),
        false => one.iter().chain(more).cloned().collect(),
    }
}

/// Columns, each once, in the order first met.
#[derive(Default)]
struct EachOnce {
    columns: Vec<DrawnColumn>,
    held: HashSet<DrawnColumn>,
}

impl EachOnce {
    fn add(&mut self, columns: impl IntoIterator<Item = DrawnColumn>) {
        for column in columns {
            if self.held.insert(column.clone()) {
                self.columns.push(column);
            }
        }
    }
}

/// Names the columns a statement reads, following each made by an earlier
/// statement to what it was made from.
pub struct Origins<'a> {
    pub tables: &'a ScanIndex,
    pub bindings: &'a BindingTable,
    /// What lowering learned of the tables the statement reads.
    pub known: Option<&'a IndexedCatalogContext>,
}

impl Origins<'_> {
    /// The column `column` of a source by its name; one read of the rows a
    /// trigger's body names, by those it is of the trigger's table.
    fn named(&self, column: ColumnId) -> Vec<DrawnColumn> {
        let source = self
            .tables
            .source_column(column, self.bindings)
            .unwrap_or(column);
        if let Some(rows) = self.of_rows(source) {
            return rows.columns.clone();
        }
        self.bindings
            .get(source)
            .map(|binding| {
                let name = binding.display_name.clone();
                let table = self.tables.table_of(column, self.bindings);
                let function = self.tables.function_of(column, self.bindings);
                // A user's table function gives its columns as a view does.
                match (table, function) {
                    (None, Some(function)) => DrawnColumn::of_function(function.clone(), name),
                    (table, _) => DrawnColumn::new(table.cloned(), name),
                }
            })
            .into_iter()
            .collect()
    }

    /// The columns of a trigger's table `source` is, where it is read of the
    /// rows the trigger's body names.
    fn of_rows(&self, source: ColumnId) -> Option<&ColumnOfRows> {
        self.known?.column_of_rows(source)
    }

    /// `columns`, each by its name, each once.
    pub fn drawn(&self, columns: impl IntoIterator<Item = ColumnId>) -> Vec<DrawnColumn> {
        let mut drawn = EachOnce::default();
        for column in columns {
            let made = self.known.and_then(|known| known.column_made_from(column));
            let own = match made {
                None => true,
                Some((_, MadeAs::Table)) => true,
                // A variable is no column a value is drawn from.
                Some((_, MadeAs::Variable)) => false,
                Some((from, MadeAs::TemporaryTable | MadeAs::View | MadeAs::MaterializedView)) => {
                    from.itself
                }
            };
            if own {
                drawn.add(self.named(column));
            }
            if let Some((from, _)) = made {
                drawn.add(from.drawn.iter().cloned());
            }
        }
        drawn.columns
    }

    /// `columns` as the statement reads them, each by its name, each once,
    /// and followed no further: of a variable, what gave it its value read.
    pub fn read(&self, columns: impl IntoIterator<Item = ColumnId>) -> Vec<DrawnColumn> {
        let mut read = EachOnce::default();
        for column in columns {
            match self.known.and_then(|known| known.column_made_from(column)) {
                Some((from, MadeAs::Variable)) => read.add(from.read.iter().cloned()),
                Some((
                    _,
                    MadeAs::Table
                    | MadeAs::TemporaryTable
                    | MadeAs::View
                    | MadeAs::MaterializedView,
                ))
                | None => read.add(self.named(column)),
            }
        }
        read.columns
    }

    /// What was read to give the variable `column` is read from its value;
    /// `None` for a column that is no variable's. Empty where that is not
    /// known.
    pub fn read_of_variable(&self, column: ColumnId) -> Option<Vec<DrawnColumn>> {
        let origin = &self.bindings.get(column)?.origin;
        matches!(origin, crate::ir::column::ColumnOrigin::Variable { .. }).then(|| {
            let made = self.known.and_then(|known| known.column_made_from(column));
            made.map_or_else(Vec::new, |(from, _)| from.read.to_vec())
        })
    }

    /// Whether [`Self::drawn`] gives every column `columns` hold values of:
    /// no statement before left values not known in one.
    pub fn complete(&self, columns: impl IntoIterator<Item = ColumnId>) -> bool {
        columns.into_iter().all(|column| {
            let source = self
                .tables
                .source_column(column, self.bindings)
                .unwrap_or(column);
            self.of_rows(source).is_none_or(|rows| rows.complete)
                && self
                    .known
                    .and_then(|known| known.column_made_from(column))
                    .is_none_or(|(from, _)| from.complete)
        })
    }

    /// Where values drawn from `columns` come from.
    pub fn from_columns(&self, columns: Vec<ColumnId>) -> MadeFrom {
        MadeFrom {
            complete: self.complete(columns.iter().copied()),
            read: self.read(columns.iter().copied()).into(),
            drawn: self.drawn(columns).into(),
            itself: false,
            is: None,
        }
    }

    /// The column `end`, a column of a source, is: through a view a script
    /// made, what its query hands on, `None` where that is computed.
    pub fn same(&self, end: ColumnId) -> Option<SameColumn> {
        let made = self.known.and_then(|known| known.column_made_from(end));
        let mut named = self.named(end).into_iter();
        let (Some(own), None) = (named.next(), named.next()) else {
            return None;
        };
        let view = match made {
            None | Some((_, MadeAs::Table | MadeAs::TemporaryTable)) => {
                return Some(SameColumn {
                    column: own,
                    hops: Vec::new(),
                })
            }
            Some((from, MadeAs::View)) => (from, LineageHopKind::View),
            Some((from, MadeAs::MaterializedView)) => (from, LineageHopKind::MaterializedView),
            Some((from, MadeAs::Variable)) => (from, LineageHopKind::Variable),
        };
        let (from, kind) = view;
        let through = from.is.as_ref()?;
        let name = match kind {
            LineageHopKind::Variable => Some(own.name().written()),
            LineageHopKind::Cte
            | LineageHopKind::DerivedTable
            | LineageHopKind::View
            | LineageHopKind::MaterializedView
            | LineageHopKind::Model => own.table().map(|table| table.name.clone()),
        };
        let mut hops = vec![(kind, name)];
        hops.extend(through.hops.iter().cloned());
        Some(SameColumn {
            column: through.column.clone(),
            hops,
        })
    }

    /// Where the values of `output`, a column a statement gives a relation,
    /// come from, as `reasoning` follows it; `None` where it has no answer.
    pub fn of_output(&self, output: ColumnId, reasoning: &dyn QueryReasoning) -> Option<MadeFrom> {
        let sources = reasoning.column_sources(output)?;
        let is = reasoning.column_identity(output).and_then(|identity| {
            let mut same = self.same(identity.end)?;
            let own = identity.hops.into_iter().map(|hop| {
                (
                    hop.kind,
                    hop.name.map(|(name, _)| name.as_str().to_string()),
                )
            });
            same.hops = own.chain(same.hops).collect();
            Some(Arc::new(same))
        });
        let from = self.from_columns(sources);
        Some(MadeFrom {
            is,
            complete: from.complete && !reasoning.made_from_value_not_shown(output),
            ..from
        })
    }
}

/// The tables of the statement `plan` is, for [`Origins`].
pub fn tables_of(plan: &RelPlan) -> ScanIndex {
    super::expression_fact::build_scan_index(plan)
}
