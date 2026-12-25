// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

package main

// What a PostgreSQL database holds of its views, routines, triggers,
// sequences and foreign tables. What an extension made is the extension's.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// definitionPuller reads the definitions of the database conn is connected to.
type definitionPuller struct {
	conn     querier
	database string
	// startsIn is the first schema a session searches where nothing says
	// otherwise.
	startsIn string
	*definitionsFound
}

// notOfExtension leaves out what an extension made: the object with the id
// that oid names, a row of catalog.
func notOfExtension(catalog, oid string) string {
	return fmt.Sprintf(`NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
    WHERE d.classid = 'pg_catalog.%s'::pg_catalog.regclass AND d.objid = %s AND d.deptype = 'e')`, catalog, oid)
}

func (p *definitionPuller) pull(ctx context.Context) error {
	for _, part := range []struct {
		what string
		read func(context.Context) error
	}{
		{"views", p.views}, {"routines", p.routines}, {"triggers", p.triggers},
		{"sequences", p.sequences}, {"foreign tables", p.foreignTables},
	} {
		if err := part.read(ctx); err != nil {
			return fmt.Errorf("%s: %w", part.what, err)
		}
	}
	return nil
}

// rows runs q and keeps the rows of the schemas chosen, by schema_name.
func (p *definitionPuller) rows(ctx context.Context, q string) ([]map[string]string, error) {
	rows, err := queryRows(ctx, p.conn, q)
	return p.schemas.of(rows, p.database, "schema_name"), err
}

func (p *definitionPuller) definition(row map[string]string, kind string) Definition {
	database, schema := pgIdent(p.database), pgIdent(getField(row, "schema_name"))
	return Definition{
		Name: DefinitionName{Database: &database, Schema: &schema, Name: pgIdent(getField(row, "object_name"))},
		Kind: kind,
	}
}

func (p *definitionPuller) views(ctx context.Context) error {
	rows, err := p.rows(ctx, `SELECT n.nspname AS schema_name, c.relname AS object_name, c.relkind::text AS relkind,
       pg_catalog.pg_get_viewdef(c.oid) AS definition
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('v', 'm') AND `+ofUsers+` AND `+notOfExtension("pg_class", "c.oid"))
	if err != nil {
		return err
	}
	for _, row := range rows {
		kind := "view"
		if getField(row, "relkind") == "m" {
			kind = "materialized_view"
		}
		definition := p.definition(row, kind)
		if definition.Text, err = p.text(kind, textQuery, getField(row, "definition"), whyNotGranted); err != nil {
			return err
		}
		p.found = append(p.found, definition)
	}
	return nil
}

// routineArgument is one argument of a routine, as the query of routines
// writes it.
type routineArgument struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// Mode is i, o, b (both), v (variadic) or t (a column of the result).
	Mode string `json:"mode"`
}

func (p *definitionPuller) routines(ctx context.Context) error {
	// An aggregate has no body. A function in C or of the server's own has
	// the name of its code in place of one.
	rows, err := p.rows(ctx, `SELECT n.nspname AS schema_name, f.proname AS object_name, f.prokind::text AS prokind,
       l.lanname AS language, CASE WHEN f.prosecdef THEN 1 ELSE 0 END AS runs_as_owner,
       CASE WHEN l.lanname NOT IN ('c', 'internal') THEN pg_catalog.pg_get_functiondef(f.oid) END AS definition,
       CASE WHEN f.prokind <> 'p' THEN pg_catalog.pg_get_function_result(f.oid) END AS returns,
       (SELECT pg_catalog.json_agg(pg_catalog.format_type(t.id, NULL) ORDER BY t.at)
          FROM unnest(f.proargtypes) WITH ORDINALITY AS t(id, at)) AS signature,
       (SELECT pg_catalog.json_agg(pg_catalog.json_build_object('name', COALESCE(f.proargnames[t.at], ''),
                 'type', pg_catalog.format_type(t.id, NULL), 'mode', COALESCE(f.proargmodes[t.at]::text, 'i')) ORDER BY t.at)
          FROM unnest(COALESCE(f.proallargtypes, f.proargtypes::oid[])) WITH ORDINALITY AS t(id, at)) AS arguments,
       (SELECT pg_catalog.substr(s, 13) FROM unnest(f.proconfig) AS s WHERE s LIKE 'search_path=%') AS search_path
FROM pg_catalog.pg_proc f
JOIN pg_catalog.pg_namespace n ON n.oid = f.pronamespace
JOIN pg_catalog.pg_language l ON l.oid = f.prolang
WHERE f.prokind <> 'a' AND `+ofUsers+` AND `+notOfExtension("pg_proc", "f.oid"))
	if err != nil {
		return err
	}
	for _, row := range rows {
		kind := "function"
		if getField(row, "prokind") == "p" {
			kind = "procedure"
		}
		definition := p.definition(row, kind)
		var signature []string
		var arguments []routineArgument
		for field, into := range map[string]any{"signature": &signature, "arguments": &arguments} {
			if given := getField(row, field); given != "" {
				if err := json.Unmarshal([]byte(given), into); err != nil {
					return fmt.Errorf("the %s of %s: %w", field, getField(row, "object_name"), err)
				}
			}
		}
		definition.Signature = "(" + strings.Join(signature, ", ") + ")"
		for _, argument := range arguments {
			if argument.Mode == "t" {
				continue
			}
			definition.Parameters = append(definition.Parameters, DefinitionParameter{
				Name: argument.Name, Type: argument.Type, Output: argument.Mode == "o" || argument.Mode == "b",
			})
		}
		definition.Returns = getField(row, "returns")
		definition.Language = strings.ToUpper(getField(row, "language"))
		definition.RunsAs = "caller"
		if getField(row, "runs_as_owner") == "1" {
			definition.RunsAs = "owner"
		}
		definition.StartsIn = p.searched(getField(row, "search_path"), getField(row, "schema_name"))
		if definition.Language != "C" && definition.Language != "INTERNAL" {
			if definition.Text, err = p.text(kind, textStatement, getField(row, "definition"), whyNotGranted); err != nil {
				return err
			}
		}
		p.found = append(p.found, definition)
	}
	return nil
}

// searched is where a name without a schema is looked up in a routine of
// schema: first in the schema its own search path starts with, else in the
// one a session's does.
func (p *definitionPuller) searched(path, schema string) *DefinitionPlace {
	first := p.startsIn
	for _, name := range searchPath(path) {
		if name != "$user" && name != "pg_catalog" && name != "pg_temp" {
			first = name
			break
		}
	}
	if first == "" || first == schema {
		return nil
	}
	database, within := pgIdent(p.database), pgIdent(first)
	return &DefinitionPlace{Database: &database, Schema: &within}
}

// searchPath splits a search path into its schemas, each of which may be in
// quotes.
func searchPath(path string) []string {
	var names []string
	for rest := strings.TrimSpace(path); rest != ""; {
		var name string
		if strings.HasPrefix(rest, `"`) {
			text, after := "", rest[1:]
			for {
				part, more, closed := strings.Cut(after, `"`)
				text, after = text+part, more
				if !closed || !strings.HasPrefix(after, `"`) {
					break
				}
				text, after = text+`"`, after[1:]
			}
			name = text
			_, rest, _ = strings.Cut(after, ",")
		} else {
			name, rest, _ = strings.Cut(rest, ",")
			name = strings.TrimSpace(name)
		}
		if rest = strings.TrimSpace(rest); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// Bits of pg_trigger.tgtype.
const (
	triggerBefore    = 1 << 1
	triggerInsert    = 1 << 2
	triggerDelete    = 1 << 3
	triggerUpdate    = 1 << 4
	triggerTruncate  = 1 << 5
	triggerInsteadOf = 1 << 6
)

func (p *definitionPuller) triggers(ctx context.Context) error {
	// A foreign key's are internal, and a partition's are its parent's.
	rows, err := p.rows(ctx, `SELECT n.nspname AS schema_name, t.tgname AS object_name, c.relname AS table_name, t.tgtype::int AS type,
       CASE WHEN t.tgenabled = 'D' THEN 0 ELSE 1 END AS is_enabled, pg_catalog.pg_get_triggerdef(t.oid) AS definition
FROM pg_catalog.pg_trigger t
JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE NOT t.tgisinternal AND `+ofUsers+` AND `+notOfExtension("pg_trigger", "t.oid")+`
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_trigger'::pg_catalog.regclass
    AND d.objid = t.oid AND d.refclassid = 'pg_catalog.pg_trigger'::pg_catalog.regclass)`)
	if err != nil {
		return err
	}
	for _, row := range rows {
		definition := p.definition(row, "trigger")
		definition.On = quoted(getField(row, "schema_name")) + "." + quoted(getField(row, "table_name"))
		var bits int
		if _, err := fmt.Sscan(getField(row, "type"), &bits); err != nil {
			return fmt.Errorf("the type of %s: %w", getField(row, "object_name"), err)
		}
		definition.Timing, definition.Events = triggerFires(bits)
		enabled := getField(row, "is_enabled") == "1"
		definition.Enabled = &enabled
		if definition.Text, err = p.text("trigger", textStatement, getField(row, "definition"), whyNotGranted); err != nil {
			return err
		}
		p.found = append(p.found, definition)
	}
	return nil
}

func triggerFires(bits int) (timing string, events []string) {
	switch {
	case bits&triggerInsteadOf != 0:
		timing = "instead_of"
	case bits&triggerBefore != 0:
		timing = "before"
	default:
		timing = "after"
	}
	for _, event := range []struct {
		bit  int
		name string
	}{{triggerInsert, "INSERT"}, {triggerUpdate, "UPDATE"}, {triggerDelete, "DELETE"}, {triggerTruncate, "TRUNCATE"}} {
		if bits&event.bit != 0 {
			events = append(events, event.name)
		}
	}
	return timing, events
}

func (p *definitionPuller) sequences(ctx context.Context) error {
	// An identity column's sequence is the column's own.
	rows, err := p.rows(ctx, `SELECT n.nspname AS schema_name, c.relname AS object_name, s.seqstart AS start_value, s.seqincrement AS increment
FROM pg_catalog.pg_sequence s
JOIN pg_catalog.pg_class c ON c.oid = s.seqrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE `+ofUsers+` AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
    WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.objid = c.oid AND d.deptype IN ('e', 'i'))`)
	if err != nil {
		return err
	}
	for _, row := range rows {
		definition := p.definition(row, "sequence")
		definition.Start, definition.Increment = getField(row, "start_value"), getField(row, "increment")
		p.found = append(p.found, definition)
	}
	return nil
}

func (p *definitionPuller) foreignTables(ctx context.Context) error {
	// Of a table's options, the file it reads and that file's format; a
	// user's own, which may hold a password, are never asked for.
	rows, err := p.rows(ctx, `SELECT n.nspname AS schema_name, c.relname AS object_name,
       (SELECT pg_catalog.substr(o, 10) FROM unnest(t.ftoptions) AS o WHERE o LIKE 'filename=%') AS location,
       (SELECT pg_catalog.substr(o, 8) FROM unnest(t.ftoptions) AS o WHERE o LIKE 'format=%') AS format
FROM pg_catalog.pg_foreign_table t
JOIN pg_catalog.pg_class c ON c.oid = t.ftrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE `+ofUsers+` AND `+notOfExtension("pg_class", "c.oid"))
	if err != nil {
		return err
	}
	for _, row := range rows {
		definition := p.definition(row, "external_table")
		definition.Location, definition.Format = getField(row, "location"), getField(row, "format")
		p.found = append(p.found, definition)
	}
	return nil
}

func quoted(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}
