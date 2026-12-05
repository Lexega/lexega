// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! SQL extraction from Jupyter notebook (.ipynb) files.
//!
//! Jupyter notebooks are JSON files with a well-defined schema. SQL cells
//! are identified by the `%sql` or `%%sql` magic prefix in code cells.
//! This is deterministic — we parse structured JSON, not arbitrary text.

use std::path::Path;

use serde::Deserialize;
use serde_json::value::RawValue;

use super::cells::{extract_cells, Cell, CellLanguage};
use super::{ExtractError, Extraction, OffsetMap, SqlCallPattern, SqlEmbedding};
use crate::analyzer::LineIndex;

/// Minimal representation of a Jupyter notebook (v4 schema), each cell's
/// source kept as written in the file.
#[derive(Deserialize)]
struct Notebook<'a> {
    #[serde(borrow)]
    cells: Vec<JsonCell<'a>>,
    #[serde(default)]
    metadata: serde_json::Value,
}

impl Notebook<'_> {
    /// Whether the notebook's own language is SQL, as its metadata says:
    /// Databricks' `application/vnd.databricks.v1+notebook.language`, the
    /// kernel's `kernelspec.language` or `language_info.name`. A code cell
    /// with no magic in such a notebook is SQL.
    fn is_sql(&self) -> bool {
        [
            &self.metadata["application/vnd.databricks.v1+notebook"]["language"],
            &self.metadata["kernelspec"]["language"],
            &self.metadata["language_info"]["name"],
        ]
        .iter()
        .find_map(|value| value.as_str())
        .is_some_and(|language| language.eq_ignore_ascii_case("sql"))
    }
}

#[derive(Deserialize)]
struct JsonCell<'a> {
    cell_type: String,
    /// Cell source — a single string or an array of line strings.
    #[serde(borrow)]
    source: &'a RawValue,
}

/// A cell's text, and where each byte of it is written in the notebook's
/// JSON.
struct CellText {
    text: String,
    map: OffsetMap,
}

impl CellText {
    /// The text of the cell source `raw` (a string or an array of strings)
    /// of `notebook`, the JSON text it is part of.
    fn read(raw: &RawValue, notebook: &str) -> Result<Self, serde_json::Error> {
        let parts: Vec<&RawValue> = match serde_json::from_str(raw.get()) {
            Ok(parts) => parts,
            Err(_) => vec![raw],
        };
        let mut cell = CellText {
            text: String::new(),
            map: OffsetMap::default(),
        };
        for part in parts {
            let decoded: String = serde_json::from_str(part.get())?;
            if let Some(at) = offset_in(notebook, part.get()) {
                map_json_string(&mut cell.map, part.get(), at, cell.text.len());
            }
            cell.text.push_str(&decoded);
        }
        Ok(cell)
    }
}

/// Where `inner`, a slice of `outer`, begins in it.
fn offset_in(outer: &str, inner: &str) -> Option<usize> {
    let at = (inner.as_ptr() as usize).checked_sub(outer.as_ptr() as usize)?;
    (at + inner.len() <= outer.len()).then_some(at)
}

/// Add to `map` where the decoded text of the JSON string `raw`, written at
/// byte `at` of the notebook, lies once it is decoded from byte `decoded`
/// of a cell's text on: in runs from its opening quote and after each
/// escape.
fn map_json_string(map: &mut OffsetMap, raw: &str, at: usize, decoded: usize) {
    let Some(body) = raw.strip_prefix('"') else {
        return;
    };
    let at = at + 1;
    let (mut read, mut written) = (0, decoded);
    map.push(written, at);
    while let Some(next) = body.get(read..).and_then(|rest| rest.chars().next()) {
        match next {
            '"' => break,
            '\\' => {
                let (raw_len, decoded_len) = json_escape_len(&body[read..]);
                read += raw_len;
                written += decoded_len;
                map.push(written, at + read);
            }
            other => {
                read += other.len_utf8();
                written += other.len_utf8();
            }
        }
    }
}

/// The length of the JSON escape `escape` begins with, and of the UTF-8
/// text it stands for.
fn json_escape_len(escape: &str) -> (usize, usize) {
    let unit = |from: usize| {
        escape
            .get(from..from + 4)
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
    };
    match escape.as_bytes().get(1) {
        Some(b'u') => match unit(2) {
            // A surrogate pair: one character outside the basic plane.
            Some(0xD800..=0xDBFF) if escape.get(6..8) == Some("\\u") => (12, 4),
            Some(code) => (6, char::from_u32(code).map_or(3, char::len_utf8)),
            None => (2, 1),
        },
        Some(_) => (2, 1),
        None => (1, 0),
    }
}

/// Extract the SQL of a Jupyter notebook (.ipynb) file.
///
/// Identifies code cells that begin with `%sql` or `%%sql` magic commands
/// and extracts the SQL content: for `%sql`, the rest of the cell, on the
/// magic's line or after a line break. Also detects `%sql` lines inside a
/// Python cell, and reads the Python in the other code cells as one module,
/// for the calls `patterns` name. Each fragment is placed where its text is
/// written in the notebook's JSON.
///
/// A file that is no notebook is an error.
pub fn extract_sql(
    source: &str,
    file_path: &Path,
    patterns: &[SqlCallPattern],
) -> Result<Extraction, ExtractError> {
    let invalid = |e: serde_json::Error| ExtractError::InvalidNotebook(e.to_string());
    let notebook: Notebook = serde_json::from_str(source).map_err(invalid)?;
    let lines = LineIndex::new(source);
    let sql_notebook = notebook.is_sql();
    let mut cells = Vec::new();
    for cell in &notebook.cells {
        let read = CellText::read(cell.source, source).map_err(invalid)?;
        if cell.cell_type != "code" {
            continue;
        }
        cells.extend(code_cell(&read, sql_notebook));
    }
    Ok(extract_cells(&cells, file_path, (source, &lines), patterns))
}

/// The cells of code a code cell holds: its SQL, by its magic or by the
/// notebook's language, and its Python.
fn code_cell(read: &CellText, sql_notebook: bool) -> Vec<Cell> {
    let cell_source = read.text.as_str();
    let trimmed = cell_source.trim_start();
    let magic_at = cell_source.len() - trimmed.len();
    // The SQL in `cell_source` from byte `from` to `to`.
    let sql = |from: usize, to: usize| Cell {
        language: CellLanguage::Sql(SqlEmbedding::NotebookMagicSql),
        text: cell_source[from..to].to_string(),
        map: OffsetMap::starting_at(from).then(&read.map, to - from),
    };

    // In a SQL notebook, a cell with no magic is SQL whole; `%python`
    // makes one Python.
    if sql_notebook && !trimmed.starts_with('%') {
        return vec![sql(magic_at, cell_source.len())];
    }
    if sql_notebook {
        if let Some(after) = trimmed.strip_prefix("%python") {
            if after.starts_with(char::is_whitespace) || after.is_empty() {
                // The magic's line is emptied, so the Python keeps its
                // place.
                let mut text = cell_source.to_string();
                let end = magic_at + "%python".len();
                text.replace_range(magic_at..end, &" ".repeat(end - magic_at));
                return vec![python_cell(&without_ipython_syntax(&text), read)];
            }
        }
    }
    // %%sql cell magic — entire cell is SQL
    if let Some(after_prefix) = trimmed.strip_prefix("%%sql") {
        let body_at = magic_at + "%%sql".len();
        // %%sql is a cell magic — SQL starts on the next line; all on its
        // line where there is none.
        let sql_at = after_prefix
            .find('\n')
            .map_or(body_at, |newline_pos| body_at + newline_pos + 1);
        return vec![sql(sql_at, cell_source.len())];
    }
    // %sql line magic — the rest of the cell is SQL, from the magic's line
    // or from the lines after it
    if trimmed
        .strip_prefix("%sql")
        .is_some_and(|rest| rest.starts_with(char::is_whitespace))
    {
        return vec![sql(magic_at + "%sql".len(), cell_source.len())];
    }
    // `%sql` lines in a Python cell, each its own SQL.
    let mut cells = Vec::new();
    let mut line_at = 0;
    for line in cell_source.split_inclusive('\n') {
        let text = line.trim_end_matches(['\r', '\n']);
        let line_trimmed = text.trim_start();
        if line_trimmed.starts_with("%sql ") || line_trimmed.starts_with("%sql\t") {
            let sql_at = line_at + text.len() - line_trimmed.len() + "%sql".len();
            cells.push(sql(sql_at, line_at + text.len()));
        }
        line_at += line.len();
    }
    // Another cell magic (`%%bash`, …) holds no Python.
    if !trimmed.starts_with("%%") {
        cells.push(python_cell(&without_ipython_syntax(cell_source), read));
    }
    cells
}

/// A Python cell of `text`, the cell `read` with lines emptied: each line
/// placed where the end of its line is written, an emptied line at its
/// line break.
fn python_cell(text: &str, read: &CellText) -> Cell {
    let mut to_cell = OffsetMap::default();
    let (mut at, mut written) = (0, 0);
    for (line, as_written) in text
        .split_inclusive('\n')
        .zip(read.text.split_inclusive('\n'))
    {
        to_cell.push(at, written + as_written.len() - line.len());
        at += line.len();
        written += as_written.len();
    }
    Cell {
        language: CellLanguage::Python,
        text: text.to_string(),
        map: to_cell.then(&read.map, text.len()),
    }
}

/// `cell` with each IPython line magic (`%…`) and shell escape (`!…`) line
/// emptied, so the Python around it parses and the line numbers hold.
fn without_ipython_syntax(cell: &str) -> String {
    cell.split_inclusive('\n')
        .map(|line| {
            let text = line.trim_end_matches(['\r', '\n']);
            if text.trim_start().starts_with(['%', '!']) {
                &line[text.len()..]
            } else {
                line
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn patterns() -> Vec<SqlCallPattern> {
        SqlCallPattern::spark_defaults()
    }

    fn extract(nb: &str) -> Vec<super::super::ExtractedSql> {
        extract_sql(nb, &PathBuf::from("test.ipynb"), &patterns())
            .expect("a notebook")
            .fragments
    }

    /// A notebook as Jupyter writes one: each line of a cell's source a
    /// string on a line of its own.
    fn make_notebook(cells: &[(&str, &str)]) -> String {
        let cells: Vec<serde_json::Value> = cells
            .iter()
            .map(|(cell_type, source)| {
                let lines: Vec<&str> = source.split_inclusive('\n').collect();
                serde_json::json!({"cell_type": cell_type, "metadata": {}, "outputs": [], "source": lines})
            })
            .collect();
        serde_json::to_string_pretty(&serde_json::json!({
            "cells": cells,
            "metadata": {"kernelspec": {"language": "python"}},
            "nbformat": 4,
            "nbformat_minor": 5
        }))
        .expect("a notebook")
    }

    /// The line and column where `text` is first written in `nb`.
    fn written_at(nb: &str, text: &str) -> (usize, usize) {
        let at = nb.find(text).expect("written");
        let place = crate::analyzer::LineIndex::new(nb).position(nb, at);
        (place.line, place.column)
    }

    // In a notebook whose language is SQL, a cell with no magic is SQL;
    // a `%python` cell is read as Python.
    #[test]
    fn a_sql_notebook_cell_is_sql_without_magic() {
        let nb = serde_json::json!({
            "cells": [
                {"cell_type": "code", "source": "DELETE FROM main.s.audit"},
                {"cell_type": "markdown", "source": "notes"},
                {"cell_type": "code", "source": "%python\nspark.sql(\"DROP TABLE main.s.tmp\")"},
            ],
            "metadata": {"application/vnd.databricks.v1+notebook": {"language": "sql"}},
        })
        .to_string();
        let sqls: Vec<String> = extract(&nb).into_iter().map(|f| f.sql).collect();
        assert_eq!(sqls, ["DELETE FROM main.s.audit", "DROP TABLE main.s.tmp"]);
        // In a Python notebook the same first cell is Python, and holds no SQL.
        let python = nb.replace("\"sql\"", "\"python\"");
        assert!(extract(&python)
            .iter()
            .all(|f| f.sql != "DELETE FROM main.s.audit"));
    }

    #[test]
    fn test_cell_magic_sql() {
        let nb = make_notebook(&[("code", "%%sql\nSELECT * FROM events")]);
        let results = extract(&nb);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].sql, "SELECT * FROM events");
        assert_eq!(results[0].embedding, SqlEmbedding::NotebookMagicSql);
    }

    #[test]
    fn test_line_magic_sql() {
        let nb = make_notebook(&[("code", "%sql SELECT count(*) FROM users")]);
        let results = extract(&nb);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].sql, "SELECT count(*) FROM users");
    }

    #[test]
    fn test_non_sql_cell_ignored() {
        let nb = make_notebook(&[
            ("code", "x = 1 + 2"),
            ("markdown", "# Analysis"),
            ("code", "%%sql\nDROP TABLE tmp"),
        ]);
        let results = extract(&nb);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].sql, "DROP TABLE tmp");
    }

    #[test]
    fn test_empty_sql_ignored() {
        let nb = make_notebook(&[("code", "%%sql\n   ")]);
        let results = extract(&nb);
        assert_eq!(results.len(), 0);
    }

    #[test]
    fn test_invalid_json() {
        let error = extract_sql("not json", &PathBuf::from("bad.ipynb"), &patterns())
            .expect_err("a file that is no JSON is no notebook");
        assert!(matches!(error, ExtractError::InvalidNotebook(_)));
        assert!(error
            .to_string()
            .starts_with("not a valid Jupyter notebook"));
    }

    #[test]
    fn test_a_query_assigned_in_one_cell_is_found_where_a_later_cell_runs_it() {
        let nb = make_notebook(&[
            (
                "code",
                "%pip install requests\nq = \"DROP TABLE prod.users\"",
            ),
            ("code", "import os"),
            ("code", "spark.sql(q)"),
            ("code", "%%bash\nls"),
        ]);
        let results = extract(&nb);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].sql, "DROP TABLE prod.users");
        // Placed where the string is written in the notebook.
        let origin = (results[0].origin.line, results[0].origin.column);
        assert_eq!(origin, written_at(&nb, "DROP TABLE prod.users"));
    }

    #[test]
    fn test_cells_that_reassign_a_query_run_each_value() {
        let nb = make_notebook(&[
            ("code", "q = \"DROP TABLE a.first\"\nspark.sql(q)"),
            ("code", "q = \"DROP TABLE b.second\"\nspark.sql(q)"),
        ]);
        let results = extract(&nb);
        let sql: Vec<&str> = results.iter().map(|r| r.sql.as_str()).collect();
        assert_eq!(sql, ["DROP TABLE a.first", "DROP TABLE b.second"]);
    }

    #[test]
    fn test_a_cell_that_is_no_python_does_not_hide_the_others() {
        let nb = make_notebook(&[
            ("code", "def broken(:"),
            ("code", "spark.sql(\"DROP TABLE t\")"),
        ]);
        let results = extract(&nb);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].sql, "DROP TABLE t");
    }

    #[test]
    fn test_line_magic_sql_on_the_next_line() {
        let nb = make_notebook(&[("code", "%sql\nDELETE FROM orders")]);
        let results = extract(&nb);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].sql, "DELETE FROM orders");
        let origin = (results[0].origin.line, results[0].origin.column);
        assert_eq!(origin, written_at(&nb, "DELETE FROM orders"));
    }

    #[test]
    fn test_python_calls_in_code_cells() {
        let nb = make_notebook(&[
            ("markdown", "# notes"),
            (
                "code",
                "%pip install requests\n!ls\nspark.sql(\"DROP TABLE prod.users\")",
            ),
            ("code", "cursor.execute('SELECT 1')"),
        ]);
        let results = extract(&nb);
        let found: Vec<(&str, SqlEmbedding, usize)> = results
            .iter()
            .map(|f| (f.sql.as_str(), f.embedding, f.origin.line))
            .collect();
        let line = |text: &str| written_at(&nb, text).0;
        assert_eq!(
            found,
            [
                (
                    "DROP TABLE prod.users",
                    SqlEmbedding::SparkSqlCall,
                    line("DROP TABLE prod.users")
                ),
                ("SELECT 1", SqlEmbedding::ExecuteCall, line("SELECT 1")),
            ]
        );
    }

    // A cell's SQL is placed on the line of the notebook file its text is
    // written on, its column counted in characters and UTF-16 units past
    // the escapes the file writes before it.
    #[test]
    fn a_cells_sql_is_placed_where_the_notebook_writes_it() {
        let nb = make_notebook(&[
            ("markdown", "# notes\n"),
            ("code", "%%sql\nSELECT 1;\nSELECT \"ñ€😀\" AS a, x = NULL"),
        ]);
        assert!(
            nb.contains(r#"    "SELECT \"ñ€😀\" AS a, x = NULL""#),
            "{nb}"
        );
        let fragment = extract(&nb).into_iter().next().expect("the cell");
        let x = fragment.sql.find("x = NULL").expect("x");
        let place = fragment.place(x);
        assert_eq!((place.line, place.column, place.utf16_column), (18, 31, 32));
        assert_eq!((place.line, place.column), written_at(&nb, "x = NULL"));
        let select = fragment.place(0);
        assert_eq!((select.line, select.column), written_at(&nb, "SELECT 1"));
    }

    // A magic cell's SQL is placed where its text is written, after the
    // magic and any blank line; a Python string's column counts
    // characters.
    #[test]
    fn a_magic_cells_sql_is_placed_where_it_begins() {
        let nb = make_notebook(&[
            ("code", "%sql DELETE FROM main.sales.ia"),
            ("code", "\n%sql DELETE FROM a.b"),
            ("code", "%%sql\n\n  DELETE FROM x"),
            (
                "code",
                "x = 1\n%sql DELETE FROM main.sales.id\nñ = 1; spark.sql(\"DELETE FROM main.sales.ie\")",
            ),
        ]);
        let found: Vec<(String, (usize, usize))> = extract(&nb)
            .into_iter()
            .map(|f| (f.sql, (f.origin.line, f.origin.column)))
            .collect();
        let at = |sql: &str| (sql.to_string(), written_at(&nb, sql));
        assert_eq!(
            found,
            [
                at("DELETE FROM main.sales.ia"),
                at("DELETE FROM a.b"),
                at("DELETE FROM x"),
                at("DELETE FROM main.sales.id"),
                at("DELETE FROM main.sales.ie"),
            ]
        );
    }

    #[test]
    fn test_multiple_sql_cells() {
        let nb = make_notebook(&[
            ("code", "%%sql\nCREATE TABLE t1 (id INT)"),
            ("code", "%%sql\nINSERT INTO t1 VALUES (1)"),
            ("code", "%%sql\nSELECT * FROM t1"),
        ]);
        let results = extract(&nb);
        assert_eq!(results.len(), 3);
    }
}
