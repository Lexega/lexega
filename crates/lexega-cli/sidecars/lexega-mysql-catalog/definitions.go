// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

package main

// What a MySQL server holds of its views, routines, triggers and events.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/go-sql-driver/mysql"
)

// definitionPuller reads the definitions of the databases among.
type definitionPuller struct {
	conn  querier
	among string
	*definitionsFound
}

func (p *definitionPuller) pull(ctx context.Context) error {
	for _, part := range []struct {
		what string
		read func(context.Context) error
	}{{"views", p.views}, {"routines", p.routines}, {"triggers", p.triggers}, {"events", p.events}} {
		if err := part.read(ctx); err != nil {
			return fmt.Errorf("%s: %w", part.what, err)
		}
	}
	return p.hidden(ctx)
}

// hidden says which kinds the server keeps from the user: it lists none of
// them, and gives no error, where the user lacks a privilege.
func (p *definitionPuller) hidden(ctx context.Context) error {
	grants, err := grantsOf(ctx, p.conn)
	if err != nil {
		return fmt.Errorf("the user's grants: %w", err)
	}
	rows, err := queryRows(ctx, p.conn, "SELECT schema_name AS name FROM information_schema.schemata WHERE schema_name "+p.among)
	if err != nil {
		return fmt.Errorf("databases: %w", err)
	}
	for _, needed := range []struct {
		kinds []string
		// any one of these on a whole database shows them all, as one of
		// everywhere does on every database.
		there, everywhere []string
	}{
		{[]string{"procedure", "function"}, []string{"CREATE ROUTINE", "ALTER ROUTINE", "EXECUTE"}, []string{"SHOW_ROUTINE", "SELECT"}},
		{[]string{"trigger"}, []string{"TRIGGER"}, nil},
		{[]string{"event"}, []string{"EVENT"}, nil},
	} {
		shows := func(database string) bool {
			return slices.ContainsFunc(grants, func(g grant) bool {
				if g.table != "*" || !g.covers(database, "") {
					return false
				}
				return g.first(append(needed.there, "ALL PRIVILEGES")...) != "" || g.database == "*" && g.first(needed.everywhere...) != ""
			})
		}
		if slices.ContainsFunc(rows, func(row map[string]string) bool { return !shows(getField(row, "name")) }) {
			for _, kind := range needed.kinds {
				p.unread = append(p.unread, UnreadDefinitions{Kind: kind, Why: whyNotGranted})
			}
		}
	}
	return nil
}

func definitionOf(row map[string]string, kind string) Definition {
	schema := mysqlIdent(getField(row, "schema_name"))
	return Definition{
		Name:        DefinitionName{Schema: &schema, Name: mysqlIdent(getField(row, "object_name"))},
		Kind:        kind,
		LastAltered: getField(row, "altered"),
	}
}

// A time of the server, whose session is in UTC, as RFC 3339.
const utcOf = "DATE_FORMAT(%s, '%%Y-%%m-%%dT%%H:%%i:%%sZ')"

func (p *definitionPuller) views(ctx context.Context) error {
	// The text is empty for a user without SHOW VIEW.
	rows, err := queryRows(ctx, p.conn, `SELECT table_schema AS schema_name, table_name AS object_name, view_definition AS definition
FROM information_schema.views WHERE table_schema `+p.among)
	if err != nil {
		return err
	}
	for _, row := range rows {
		definition := definitionOf(row, "view")
		if definition.Text, err = p.text("view", textQuery, getField(row, "definition"), whyNotGranted); err != nil {
			return err
		}
		p.found = append(p.found, definition)
	}
	return nil
}

// gone and refused are the numbers of the server's errors for an object that
// was dropped after it was listed, and for one the user may not see.
var (
	gone    = map[uint16]bool{1305: true, 1360: true, 1539: true}
	refused = map[uint16]bool{1044: true, 1142: true, 1227: true, 1370: true}
)

// created gives the statement that makes the object of definition, as
// `SHOW CREATE what` has it in column; there is none where it was dropped
// since. That of the earlier snapshot is taken where nothing has changed.
func (p *definitionPuller) created(ctx context.Context, definition Definition, what, column string) (text string, there bool, err error) {
	if !p.choice.wants(definition.Kind) {
		return "", true, nil
	}
	if _, text, same := p.previous.unchanged(definition); same {
		return text, true, nil
	}
	name := backtickQuote(definition.Name.Schema.Name) + "." + backtickQuote(definition.Name.Name.Name)
	rows, err := queryRows(ctx, p.conn, "SHOW CREATE "+what+" "+name)
	var said *mysql.MySQLError
	switch {
	case errors.As(err, &said) && gone[said.Number]:
		return "", false, nil
	case errors.As(err, &said) && refused[said.Number]:
		return "", true, nil
	case err != nil:
		return "", false, fmt.Errorf("%s: %w", name, err)
	case len(rows) == 0:
		return "", false, nil
	}
	return getField(rows[0], column), true, nil
}

// add adds definition with the statement that makes it.
func (p *definitionPuller) add(ctx context.Context, definition Definition, what, column string) error {
	text, there, err := p.created(ctx, definition, what, column)
	if err != nil || !there {
		return err
	}
	if definition.Text, err = p.text(definition.Kind, textStatement, text, whyNotGranted); err != nil {
		return err
	}
	p.found = append(p.found, definition)
	return nil
}

func (p *definitionPuller) routines(ctx context.Context) error {
	arguments, err := queryRows(ctx, p.conn, `SELECT specific_schema AS schema_name, specific_name AS object_name, routine_type AS routine_type,
       parameter_name AS name, parameter_mode AS mode, dtd_identifier AS type
FROM information_schema.parameters WHERE specific_schema `+p.among+` AND ordinal_position > 0
ORDER BY specific_schema, specific_name, routine_type, ordinal_position`)
	if err != nil {
		return fmt.Errorf("parameters: %w", err)
	}
	routine := func(row map[string]string) string {
		return strings.Join([]string{getField(row, "routine_type"), getField(row, "schema_name"), getField(row, "object_name")}, "\x00")
	}
	parameters := map[string][]DefinitionParameter{}
	for _, row := range arguments {
		mode := getField(row, "mode")
		parameters[routine(row)] = append(parameters[routine(row)], DefinitionParameter{
			Name: getField(row, "name"), Type: getField(row, "type"), Output: mode == "OUT" || mode == "INOUT",
		})
	}
	rows, err := queryRows(ctx, p.conn, `SELECT routine_schema AS schema_name, routine_name AS object_name, routine_type AS routine_type,
       dtd_identifier AS returns, security_type AS security_type, external_language AS language, `+fmt.Sprintf(utcOf, "last_altered")+` AS altered
FROM information_schema.routines WHERE routine_schema `+p.among)
	if err != nil {
		return err
	}
	for _, row := range rows {
		what := getField(row, "routine_type")
		definition := definitionOf(row, strings.ToLower(what))
		definition.Parameters, definition.Returns = parameters[routine(row)], getField(row, "returns")
		definition.Language = strings.ToUpper(getField(row, "language"))
		definition.RunsAs = "owner"
		if getField(row, "security_type") == "INVOKER" {
			definition.RunsAs = "caller"
		}
		if err := p.add(ctx, definition, what, "create "+strings.ToLower(what)); err != nil {
			return err
		}
	}
	return nil
}

func (p *definitionPuller) triggers(ctx context.Context) error {
	rows, err := queryRows(ctx, p.conn, `SELECT trigger_schema AS schema_name, trigger_name AS object_name, event_manipulation AS event,
       event_object_schema AS table_schema, event_object_table AS table_name, action_timing AS timing, `+fmt.Sprintf(utcOf, "created")+` AS altered
FROM information_schema.triggers WHERE trigger_schema `+p.among)
	if err != nil {
		return err
	}
	for _, row := range rows {
		definition := definitionOf(row, "trigger")
		definition.On = backtickQuote(getField(row, "table_schema")) + "." + backtickQuote(getField(row, "table_name"))
		definition.Timing = strings.ToLower(getField(row, "timing"))
		definition.Events = []string{getField(row, "event")}
		if err := p.add(ctx, definition, "TRIGGER", "sql original statement"); err != nil {
			return err
		}
	}
	return nil
}

func (p *definitionPuller) events(ctx context.Context) error {
	rows, err := queryRows(ctx, p.conn, `SELECT event_schema AS schema_name, event_name AS object_name, status AS status,
       CASE event_type WHEN 'RECURRING' THEN CONCAT('EVERY ', interval_value, ' ', interval_field)
                       ELSE CONCAT('AT ', execute_at) END AS schedule, `+fmt.Sprintf(utcOf, "last_altered")+` AS altered
FROM information_schema.events WHERE event_schema `+p.among)
	if err != nil {
		return err
	}
	for _, row := range rows {
		definition := definitionOf(row, "event")
		definition.Schedule = getField(row, "schedule")
		enabled := getField(row, "status") == "ENABLED"
		definition.Enabled = &enabled
		if err := p.add(ctx, definition, "EVENT", "create event"); err != nil {
			return err
		}
	}
	return nil
}

func backtickQuote(name string) string {
	return "`" + strings.ReplaceAll(name, "`", "``") + "`"
}
