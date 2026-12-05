// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! A notebook as cells. Whatever the file's format, each cell is code in one
//! language, with where each of its bytes is written in the file: a SQL cell
//! is one fragment, and the Python cells are one module, read for the SQL
//! calls in it.

use std::path::Path;

use super::{python, ExtractedSql, Extraction, OffsetMap, SqlCallPattern, SqlEmbedding};
use crate::analyzer::LineIndex;

/// The language a cell's code is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CellLanguage {
    /// SQL, read as a fragment of this embedding.
    Sql(SqlEmbedding),
    Python,
}

/// A cell's code, and where each byte of it is written in the file.
pub(crate) struct Cell {
    pub(crate) language: CellLanguage,
    pub(crate) text: String,
    /// Takes bytes of `text` to bytes of the file.
    pub(crate) map: OffsetMap,
}

/// The SQL in `cells` of the file `host` (its text and line index), in file
/// order: each SQL cell's text as a fragment, and the Python cells read as
/// one module, as the cells share one namespace. Where that module does not
/// parse, each Python cell is read alone, and one that does not parse is
/// listed unread.
pub(crate) fn extract_cells(
    cells: &[Cell],
    file_path: &Path,
    host: (&str, &LineIndex),
    patterns: &[SqlCallPattern],
) -> Extraction {
    let mut found = Extraction::default();
    let mut python_cells: Vec<&Cell> = Vec::new();
    for cell in cells {
        match cell.language {
            CellLanguage::Sql(embedding) => {
                found
                    .fragments
                    .extend(sql_cell(cell, embedding, file_path, host));
            }
            CellLanguage::Python => python_cells.push(cell),
        }
    }
    if !python_cells.is_empty() {
        let (module, placed) = joined(&python_cells);
        match python::extract_placed(&module, &placed, host, file_path, patterns) {
            Ok(read) => found.extend(read),
            Err(error) if python_cells.len() == 1 => {
                found
                    .unread
                    .push(python::unparsed(&error, &placed, host, file_path));
            }
            Err(_) => {
                for cell in python_cells {
                    let (module, placed) = joined(&[cell]);
                    match python::extract_placed(&module, &placed, host, file_path, patterns) {
                        Ok(read) => found.extend(read),
                        Err(error) => {
                            found
                                .unread
                                .push(python::unparsed(&error, &placed, host, file_path));
                        }
                    }
                }
            }
        }
    }
    found.in_file_order()
}

/// A SQL cell's fragment: its text without the whitespace around it. None
/// where the cell holds no SQL.
fn sql_cell(
    cell: &Cell,
    embedding: SqlEmbedding,
    file_path: &Path,
    host: (&str, &LineIndex),
) -> Option<ExtractedSql> {
    let sql = cell.text.trim();
    if sql.is_empty() {
        return None;
    }
    let sql_at = cell.text.len() - cell.text.trim_start().len();
    Some(ExtractedSql::placed_in(
        sql.to_string(),
        file_path,
        host,
        &OffsetMap::starting_at(sql_at).then(&cell.map, sql.len()),
        embedding,
        false,
    ))
}

/// `cells` as one module, each ending its line, and where each byte of the
/// module is in the file.
fn joined(cells: &[&Cell]) -> (String, OffsetMap) {
    let mut module = String::new();
    let mut placed = OffsetMap::default();
    for cell in cells {
        let start = module.len();
        for &(from, to) in &cell.map.0 {
            placed.push(start + from, to);
        }
        module.push_str(&cell.text);
        if !module.ends_with('\n') {
            module.push('\n');
        }
    }
    (module, placed)
}
