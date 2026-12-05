// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! SQL extraction from Databricks source notebooks, `.py` and `.sql`.
//!
//! A Databricks notebook stored as source has a deterministic format, its
//! markers comments of the file's language (`#` in a `.py` notebook, `--` in
//! a `.sql` one):
//!
//! - **Header**: `# Databricks notebook source` (first line)
//! - **Cell delimiter**: `# COMMAND ----------` (separates cells)
//! - **Magic cells**: each line prefixed with `# MAGIC `, the first naming
//!   the cell's language: `%sql`, `%python`, `%md`, `%scala`, …
//!
//! A cell with no magic is in the file's language. This parser operates on
//! the file-format specification — no heuristics.

use std::path::Path;

use super::cells::{extract_cells, Cell, CellLanguage};
use super::{Extraction, OffsetMap, SqlCallPattern, SqlEmbedding};
use crate::analyzer::LineIndex;

/// A source notebook's format: the comment its markers are written in, and
/// the language of a cell with no magic.
struct SourceFormat {
    comment: &'static str,
    plain: CellLanguage,
}

const PYTHON_SOURCE: SourceFormat = SourceFormat {
    comment: "#",
    plain: CellLanguage::Python,
};

const SQL_SOURCE: SourceFormat = SourceFormat {
    comment: "--",
    plain: CellLanguage::Sql(SqlEmbedding::DatabricksMagicSql),
};

impl SourceFormat {
    fn header(&self) -> String {
        format!("{} Databricks notebook source", self.comment)
    }

    fn delimiter(&self) -> String {
        format!("{} COMMAND ----------", self.comment)
    }

    fn magic(&self) -> String {
        format!("{} MAGIC", self.comment)
    }

    /// Whether `source` begins with this format's header.
    fn is_notebook(&self, source: &str) -> bool {
        source
            .trim_start_matches('\u{feff}')
            .lines()
            .next()
            .is_some_and(|line| line.trim() == self.header())
    }
}

/// Check whether a file is a Databricks `.py` notebook by examining its
/// first line.
#[must_use]
pub fn is_databricks_notebook(source: &str) -> bool {
    PYTHON_SOURCE.is_notebook(source)
}

/// Extract the SQL of a Databricks `.py` notebook: each SQL magic cell's
/// SQL, each line placed where it begins behind its magic prefix, and the
/// calls `patterns` names in its Python cells, read as one module. A file
/// without the header holds none.
pub fn extract_sql(source: &str, file_path: &Path, patterns: &[SqlCallPattern]) -> Extraction {
    if !PYTHON_SOURCE.is_notebook(source) {
        return Extraction::default();
    }
    let cells: Vec<Cell> = notebook_cells(source, &PYTHON_SOURCE)
        .into_iter()
        .map(|cell| cell.cell)
        .collect();
    let lines = LineIndex::new(source);
    extract_cells(&cells, file_path, (source, &lines), patterns)
}

/// The SQL of a Databricks `.sql` notebook that its SQL is not: the magic
/// cells, which a SQL reader takes for comments, each `%python` cell read
/// for the calls `patterns` names and each `%sql` cell as SQL. None for a
/// file without the header.
pub fn extract_python_of_sql_notebook(
    source: &str,
    file_path: &Path,
    patterns: &[SqlCallPattern],
) -> Option<Extraction> {
    if !SQL_SOURCE.is_notebook(source) {
        return None;
    }
    let cells: Vec<Cell> = notebook_cells(source, &SQL_SOURCE)
        .into_iter()
        .filter(|cell| cell.magic)
        .map(|cell| cell.cell)
        .collect();
    let lines = LineIndex::new(source);
    Some(extract_cells(&cells, file_path, (source, &lines), patterns))
}

/// A cell of a source notebook, and whether it is written as magic lines.
struct SourceCell {
    cell: Cell,
    magic: bool,
}

/// A line of a file, without its line break, and the byte it begins at.
#[derive(Clone, Copy)]
struct Line<'s> {
    text: &'s str,
    at: usize,
}

/// The cells of the source notebook `source`, of `format`: each cell of
/// code in a language Lexega reads. A markdown, Scala or other magic cell
/// is left out.
fn notebook_cells(source: &str, format: &SourceFormat) -> Vec<SourceCell> {
    let delimiter = format.delimiter();
    let mut cells = Vec::new();
    let mut cell: Vec<Line> = Vec::new();
    let mut at = 0;
    for raw in source.split_inclusive('\n') {
        let text = raw.strip_suffix('\n').unwrap_or(raw);
        let text = text.strip_suffix('\r').unwrap_or(text);
        if text.trim() == delimiter {
            cells.extend(read_cell(&cell, source, format));
            cell.clear();
        } else {
            cell.push(Line { text, at });
        }
        at += raw.len();
    }
    cells.extend(read_cell(&cell, source, format));
    cells
}

/// The cell `lines` of `source` hold. A cell whose first line that is no
/// blank line, header or other comment is a magic line is a magic cell, of
/// the language that line names, when every line after it is a magic line,
/// a blank line or a comment; any other is in the file's language, whole.
fn read_cell(lines: &[Line], source: &str, format: &SourceFormat) -> Option<SourceCell> {
    let first = lines.first()?;
    let last = lines.last()?;
    let plain = || {
        let end = last.at + last.text.len();
        Some(SourceCell {
            cell: Cell {
                language: format.plain,
                text: source.get(first.at..end)?.to_string(),
                map: OffsetMap::starting_at(first.at),
            },
            magic: false,
        })
    };
    let magic = format.magic();
    let header = format.header();
    let significant = lines.iter().find(|line| {
        let trimmed = line.text.trim();
        !trimmed.is_empty()
            && trimmed != header
            && (!trimmed.starts_with(format.comment) || trimmed.starts_with(&magic))
    });
    let Some(opening) = significant else {
        return plain();
    };
    let Some(first_magic) = magic_content(opening, &magic) else {
        return plain();
    };
    let (language, skip) = if let Some(rest) = cell_magic(first_magic.text, "%sql") {
        (CellLanguage::Sql(SqlEmbedding::DatabricksMagicSql), rest)
    } else {
        let rest = cell_magic(first_magic.text, "%python")?;
        (CellLanguage::Python, rest)
    };
    let mut text = String::new();
    let mut map = OffsetMap::default();
    let opening_index = lines
        .iter()
        .position(|line| line.at == opening.at)
        .unwrap_or_default();
    for (index, line) in lines.iter().enumerate().skip(opening_index) {
        let content = if index == opening_index {
            Line {
                text: &first_magic.text[skip..],
                at: first_magic.at + skip,
            }
        } else if line.text.trim().is_empty()
            || (line.text.trim().starts_with(format.comment)
                && magic_content(line, &magic).is_none())
        {
            // A blank line, or a comment of the file's own, is a blank line
            // of the cell.
            Line {
                text: "",
                at: line.at + line.text.len(),
            }
        } else {
            match magic_content(line, &magic) {
                Some(content) => content,
                None => return plain(),
            }
        };
        if index > opening_index {
            text.push('\n');
        }
        map.push(text.len(), content.at);
        text.push_str(content.text);
    }
    Some(SourceCell {
        cell: Cell {
            language,
            text,
            map,
        },
        magic: true,
    })
}

/// What a magic line holds behind its `<comment> MAGIC ` prefix, and where
/// that begins; empty for a bare `<comment> MAGIC`. None for a line that is
/// no magic line.
fn magic_content<'s>(line: &Line<'s>, magic: &str) -> Option<Line<'s>> {
    let lead = line.text.len() - line.text.trim_start().len();
    let trimmed = line.text.trim();
    let rest = trimmed.strip_prefix(magic)?;
    if rest.is_empty() {
        return Some(Line {
            text: "",
            at: line.at + lead + trimmed.len(),
        });
    }
    let content = rest.strip_prefix(' ')?;
    Some(Line {
        text: content,
        at: line.at + lead + magic.len() + 1,
    })
}

/// Where the code after the cell magic `name` begins in `content`, a
/// magic cell's first line: past one space, on the magic's own line. None
/// where the line is another magic.
fn cell_magic(content: &str, name: &str) -> Option<usize> {
    let rest = content.strip_prefix(name)?;
    if rest.is_empty() {
        return Some(name.len());
    }
    rest.starts_with(char::is_whitespace)
        .then(|| name.len() + rest.chars().next().map_or(0, char::len_utf8))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_is_databricks_notebook() {
        assert!(is_databricks_notebook(
            "# Databricks notebook source\nx = 1"
        ));
        assert!(!is_databricks_notebook("# regular python\nx = 1"));
        assert!(!is_databricks_notebook(""));
    }

    #[test]
    fn test_is_databricks_notebook_with_bom() {
        assert!(is_databricks_notebook(
            "\u{feff}# Databricks notebook source\nx = 1"
        ));
    }

    #[test]
    fn test_simple_sql_cell() {
        let source = r#"# Databricks notebook source

x = 1

# COMMAND ----------

# MAGIC %sql
# MAGIC SELECT * FROM catalog.schema.events
# MAGIC WHERE date > '2024-01-01'
"#;
        let results = extract_sql(source, &PathBuf::from("notebook.py"), &[]).fragments;
        assert_eq!(results.len(), 1);
        assert!(results[0]
            .sql
            .contains("SELECT * FROM catalog.schema.events"));
        assert!(results[0].sql.contains("WHERE date > '2024-01-01'"));
        assert_eq!(results[0].embedding, SqlEmbedding::DatabricksMagicSql);
    }

    #[test]
    fn a_python_cells_sql_calls_are_extracted_in_file_order() {
        let source = r#"# Databricks notebook source

spark.sql("CREATE TABLE t1 (id INT)")

# COMMAND ----------

# MAGIC %sql
# MAGIC INSERT INTO t1 VALUES (1)

# COMMAND ----------

query = "DROP TABLE t1"
spark.sql(sqlQuery=query)
"#;
        let results = extract_sql(
            source,
            &PathBuf::from("notebook.py"),
            &SqlCallPattern::spark_defaults(),
        )
        .fragments;
        let found: Vec<(&str, usize, SqlEmbedding)> = results
            .iter()
            .map(|fragment| {
                (
                    fragment.sql.as_str(),
                    fragment.origin.line,
                    fragment.embedding,
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                ("CREATE TABLE t1 (id INT)", 3, SqlEmbedding::SparkSqlCall),
                // A cell is placed where its SQL begins, the line after its
                // `%sql` line.
                (
                    "INSERT INTO t1 VALUES (1)",
                    8,
                    SqlEmbedding::DatabricksMagicSql
                ),
                // A variable's string is placed where it is assigned.
                ("DROP TABLE t1", 12, SqlEmbedding::SparkSqlCall),
            ]
        );
    }

    #[test]
    fn test_multiple_sql_cells() {
        let source = r#"# Databricks notebook source

# COMMAND ----------

# MAGIC %sql
# MAGIC CREATE TABLE t1 (id INT)

# COMMAND ----------

x = spark.sql("other")

# COMMAND ----------

# MAGIC %sql
# MAGIC DROP TABLE t1
"#;
        let results = extract_sql(source, &PathBuf::from("notebook.py"), &[]).fragments;
        assert_eq!(results.len(), 2);
        assert!(results[0].sql.contains("CREATE TABLE t1"));
        assert!(results[1].sql.contains("DROP TABLE t1"));
    }

    #[test]
    fn test_markdown_cell_ignored() {
        let source = r#"# Databricks notebook source

# COMMAND ----------

# MAGIC %md
# MAGIC # Analysis Notebook

# COMMAND ----------

# MAGIC %sql
# MAGIC SELECT 1
"#;
        let results = extract_sql(source, &PathBuf::from("notebook.py"), &[]).fragments;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].sql, "SELECT 1");
    }

    #[test]
    fn test_python_cell_ignored() {
        let source = r#"# Databricks notebook source

x = 1
y = x + 2

# COMMAND ----------

# MAGIC %sql
# MAGIC SELECT 1
"#;
        let results = extract_sql(source, &PathBuf::from("notebook.py"), &[]).fragments;
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn test_not_databricks_notebook() {
        let source = "# Regular Python file\nimport os\n";
        let results = extract_sql(source, &PathBuf::from("script.py"), &[]).fragments;
        assert_eq!(results.len(), 0);
    }

    #[test]
    fn every_sql_cell_is_placed_at_the_line_its_sql_begins_on() {
        let source = "# Databricks notebook source\n# MAGIC %sql SELECT 1\n\n# COMMAND ----------\n\n# MAGIC %sql SELECT 2\n\n# COMMAND ----------\n# MAGIC %sql\n# MAGIC SELECT 3\n";
        let lines: Vec<(String, usize)> = extract_sql(source, &PathBuf::from("notebook.py"), &[])
            .fragments
            .into_iter()
            .map(|fragment| (fragment.sql, fragment.origin.line))
            .collect();
        assert_eq!(
            lines,
            [
                ("SELECT 1".to_string(), 2),
                ("SELECT 2".to_string(), 6),
                ("SELECT 3".to_string(), 10),
            ]
        );
    }

    // A cell's SQL is placed at the line and column where it begins, behind
    // the `# MAGIC ` prefix, past a blank magic line; a Python string's
    // column counts characters.
    #[test]
    fn a_cells_sql_is_placed_where_it_begins_behind_its_magic_prefix() {
        let source = "# Databricks notebook source\n# MAGIC %sql\n# MAGIC DELETE FROM main.sales.nb\n\n# COMMAND ----------\n\n# MAGIC %sql DELETE FROM main.sales.inl\n\n# COMMAND ----------\n\n# MAGIC %sql\n# MAGIC\n# MAGIC SELECT 1;\n# MAGIC   DELETE FROM main.sales.third\n\n# COMMAND ----------\n\nñ = 1; spark.sql(\"DELETE FROM main.sales.py\")\n";
        let fragments = extract_sql(
            source,
            &PathBuf::from("notebook.py"),
            &SqlCallPattern::spark_defaults(),
        )
        .fragments;
        // The third cell's second line, column 3 (`DELETE`), is the file's
        // line 14, column 11.
        let place = |sql_offset: usize| {
            fragments
                .get(2)
                .map(|third| third.place(sql_offset))
                .map(|at| (at.line, at.column))
        };
        assert_eq!(place(12), Some((14, 11)));
        assert_eq!(place(0), Some((13, 9)));
        let found: Vec<(String, usize, usize)> = fragments
            .into_iter()
            .map(|fragment| (fragment.sql, fragment.origin.line, fragment.origin.column))
            .collect();
        let at = |sql: &str, line: usize, col: usize| (sql.to_string(), line, col);
        assert_eq!(
            found,
            [
                at("DELETE FROM main.sales.nb", 3, 9),
                at("DELETE FROM main.sales.inl", 7, 14),
                at("SELECT 1;\n  DELETE FROM main.sales.third", 13, 9),
                at("DELETE FROM main.sales.py", 18, 19),
            ]
        );
    }

    // A column in a cell's SQL counts the characters before it on the
    // file's line, and its UTF-16 units, inside the SQL as before it.
    #[test]
    fn a_column_in_a_cells_sql_counts_characters_not_bytes() {
        let source = "# Databricks notebook source\n# MAGIC %sql\n# MAGIC SELECT 'ñ€' AS a;\n# MAGIC SELECT '😀中' AS b; DELETE FROM main.sales.c\n";
        let fragments = extract_sql(source, &PathBuf::from("notebook.py"), &[]).fragments;
        let cell = fragments.first().expect("the cell");
        let delete = cell.sql.find("DELETE").expect("delete");
        let at = cell.place(delete);
        assert_eq!((at.line, at.column, at.utf16_column), (4, 27, 28));
    }

    #[test]
    fn test_inline_sql_magic() {
        let source = r#"# Databricks notebook source

# COMMAND ----------

# MAGIC %sql SELECT count(*) FROM users
"#;
        let results = extract_sql(source, &PathBuf::from("notebook.py"), &[]).fragments;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].sql, "SELECT count(*) FROM users");
    }

    #[test]
    fn test_empty_sql_cell_ignored() {
        let source = r#"# Databricks notebook source

# COMMAND ----------

# MAGIC %sql

"#;
        let results = extract_sql(source, &PathBuf::from("notebook.py"), &[]).fragments;
        assert_eq!(results.len(), 0);
    }

    // In a `.sql` notebook a cell with no magic is SQL, which the SQL reader
    // reads; the magic cells are comments to it, so a `%python` cell's calls
    // and a `%sql` cell's SQL are extracted, each placed where it is written.
    #[test]
    fn a_sql_notebooks_magic_cells_are_extracted() {
        let source = "-- Databricks notebook source\nDELETE FROM main.s.plain;\n\n-- COMMAND ----------\n\n-- MAGIC %python\n-- MAGIC spark.sql(\"DROP TABLE main.s.py\")\n-- MAGIC spark.sql(table_name)\n\n-- COMMAND ----------\n\n-- MAGIC %md\n-- MAGIC # Notes\n\n-- COMMAND ----------\n\n-- MAGIC %sql DELETE FROM main.s.magic\n";
        let found = extract_python_of_sql_notebook(
            source,
            &PathBuf::from("nb.sql"),
            &SqlCallPattern::spark_defaults(),
        )
        .expect("a notebook");
        let fragments: Vec<(String, usize, usize)> = found
            .fragments
            .into_iter()
            .map(|f| (f.sql, f.origin.line, f.origin.column))
            .collect();
        assert_eq!(
            fragments,
            [
                ("DROP TABLE main.s.py".to_string(), 7, 21),
                ("DELETE FROM main.s.magic".to_string(), 17, 15),
            ]
        );
        let unread: Vec<(usize, usize)> = found
            .unread
            .iter()
            .map(|u| (u.at.line, u.at.column))
            .collect();
        assert_eq!(unread, [(8, 20)]);
        assert!(
            extract_python_of_sql_notebook("SELECT 1;\n", &PathBuf::from("plain.sql"), &[])
                .is_none()
        );
    }
}
