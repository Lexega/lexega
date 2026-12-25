// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

package main

// What a Snowflake account holds of its views, dynamic tables, routines,
// tasks, alerts, streams, pipes, external tables, stages and sequences.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/snowflakedb/gosnowflake"
)

// showLimit is the most rows a SHOW command returns.
const showLimit = 10000

// definitionsTimeout bounds the reading of the definitions, apart from that
// of the tables.
const definitionsTimeout = 30 * time.Minute

// definitionPuller reads definitions with query.
type definitionPuller struct {
	query func(ctx context.Context, q string) ([]map[string]string, error)
	*definitionsFound
}

// utcOf writes the time a column holds as RFC 3339 in UTC.
func utcOf(column string) string {
	return "TO_VARCHAR(CONVERT_TIMEZONE('UTC', " + column + `), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"')`
}

func said(value string) bool {
	switch strings.ToLower(value) {
	case "y", "yes", "true":
		return true
	default:
		return false
	}
}

// database adds the definitions of dbName. A kind that cannot be listed is
// noted, and the others are read.
func (p *definitionPuller) database(ctx context.Context, dbName string) error {
	for _, listing := range []struct {
		kinds []string
		read  func(context.Context, string) ([]Definition, error)
	}{
		{[]string{"view", "materialized_view"}, p.views},
		{[]string{"dynamic_table"}, p.dynamicTables},
		{[]string{"procedure"}, p.procedures},
		{[]string{"function"}, p.functions},
		{[]string{"task"}, p.tasks},
		{[]string{"alert"}, p.alerts},
		{[]string{"stream"}, p.streams},
		{[]string{"pipe"}, p.pipes},
		{[]string{"external_table"}, p.externalTables},
		{[]string{"stage"}, p.stages},
		{[]string{"sequence"}, p.sequences},
	} {
		definitions, err := listing.read(ctx, dbName)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			progressf("  %s: warning: %s not read: %v", dbName, strings.Join(listing.kinds, ", "), err)
			for _, kind := range listing.kinds {
				database := identFromName(dbName)
				p.unread = append(p.unread, UnreadDefinitions{Kind: kind, Database: &database, Why: whyUnread(err)})
			}
			continue
		}
		p.found = append(p.found, definitions...)
	}
	return nil
}

// whyUnread tells what the role may not do from every other failure.
func whyUnread(err error) string {
	var refused *gosnowflake.SnowflakeError
	if errors.As(err, &refused) {
		switch refused.Number {
		// Insufficient privileges; does not exist or not authorized.
		case 3001, 2003, 2043:
			return whyNotGranted
		}
	}
	return whyNotPulled
}

// show lists what of dbName: at once, or a schema at a time where that is
// more than one listing holds.
func (p *definitionPuller) show(ctx context.Context, what, dbName string) ([]map[string]string, error) {
	rows, err := p.query(ctx, fmt.Sprintf("SHOW %s IN DATABASE %s", what, quoteIdent(dbName)))
	if err == nil && len(rows) < showLimit {
		return rows, nil
	}
	if err != nil && whyUnread(err) == whyNotGranted {
		return nil, err
	}
	schemas, err := p.query(ctx, "SHOW SCHEMAS IN DATABASE "+quoteIdent(dbName))
	if err != nil {
		return nil, err
	}
	var all []map[string]string
	for _, schema := range schemas {
		name := getFieldCI(schema, "name")
		if name == "INFORMATION_SCHEMA" || !p.schemas.takes(dbName, name) {
			continue
		}
		rows, err := p.query(ctx, fmt.Sprintf("SHOW %s IN SCHEMA %s.%s", what, quoteIdent(dbName), quoteIdent(name)))
		if err != nil {
			return nil, err
		}
		if len(rows) >= showLimit {
			progressf("  %s.%s: warning: Snowflake lists the first %d %s only; the rest are not in the snapshot",
				dbName, name, showLimit, strings.ToLower(what))
		}
		all = append(all, rows...)
	}
	return all, nil
}

// listed makes a definition of each row of the schemas chosen, but those of
// INFORMATION_SCHEMA.
func (p *definitionPuller) listed(rows []map[string]string, dbName, kind string, fill func(row map[string]string, definition *Definition) error) ([]Definition, error) {
	var definitions []Definition
	for _, row := range rows {
		schemaName, name := getFieldCI(row, "schema_name"), getFieldCI(row, "name")
		if name == "" || schemaName == "INFORMATION_SCHEMA" || !p.schemas.takes(dbName, schemaName) {
			continue
		}
		database, schema := identFromName(dbName), identFromName(schemaName)
		definition := Definition{
			Name:        DefinitionName{Database: &database, Schema: &schema, Name: identFromName(name)},
			Kind:        kind,
			LastAltered: getFieldCI(row, "altered"),
		}
		if err := fill(row, &definition); err != nil {
			return nil, err
		}
		definitions = append(definitions, definition)
	}
	return definitions, nil
}

// whyHidden is why an object has no text: a secure one shows it to its owner
// alone.
func whyHidden(secure bool) string {
	if secure {
		return whySecure
	}
	return whyNotGranted
}

func (p *definitionPuller) views(ctx context.Context, dbName string) ([]Definition, error) {
	rows, err := p.show(ctx, "VIEWS", dbName)
	if err != nil {
		return nil, err
	}
	// SHOW does not say when a view was changed.
	changed, err := p.query(ctx, fmt.Sprintf(
		`SELECT TABLE_SCHEMA AS "schema_name", TABLE_NAME AS "name", %s AS "altered" FROM %s.INFORMATION_SCHEMA.VIEWS`,
		utcOf("COALESCE(LAST_DDL, LAST_ALTERED)"), quoteIdent(dbName)))
	if err != nil {
		return nil, err
	}
	altered := map[[2]string]string{}
	for _, row := range changed {
		altered[[2]string{getFieldCI(row, "schema_name"), getFieldCI(row, "name")}] = getFieldCI(row, "altered")
	}
	return p.listed(rows, dbName, "view", func(row map[string]string, definition *Definition) error {
		if said(getFieldCI(row, "is_materialized")) {
			definition.Kind = "materialized_view"
		}
		definition.Secure = said(getFieldCI(row, "is_secure"))
		definition.LastAltered = altered[[2]string{getFieldCI(row, "schema_name"), getFieldCI(row, "name")}]
		text, err := p.text(definition.Kind, textStatement, getFieldCI(row, "text"), whyHidden(definition.Secure))
		definition.Text = text
		return err
	})
}

func (p *definitionPuller) dynamicTables(ctx context.Context, dbName string) ([]Definition, error) {
	rows, err := p.show(ctx, "DYNAMIC TABLES", dbName)
	if err != nil {
		return nil, err
	}
	return p.listed(rows, dbName, "dynamic_table", func(row map[string]string, definition *Definition) error {
		definition.TargetLag, definition.RefreshMode = getFieldCI(row, "target_lag"), getFieldCI(row, "refresh_mode")
		text, err := p.text(definition.Kind, textStatement, getFieldCI(row, "text"), whyNotGranted)
		definition.Text = text
		return err
	})
}

// routine fills what procedures and functions have alike.
func (p *definitionPuller) routine(row map[string]string, definition *Definition) error {
	definition.Parameters = parametersOf(getFieldCI(row, "signature"))
	types := make([]string, len(definition.Parameters))
	for at, parameter := range definition.Parameters {
		types[at] = parameter.Type
	}
	// Routines of one name differ in these.
	definition.Signature = "(" + strings.Join(types, ", ") + ")"
	definition.Returns = getFieldCI(row, "returns")
	definition.Language = strings.ToUpper(getFieldCI(row, "language"))
	definition.Secure = said(getFieldCI(row, "secure"))
	body := getFieldCI(row, "definition")
	switch definition.Language {
	case "", "SQL", "JAVASCRIPT":
	default:
		// The code of any other language may be in a file of a stage.
		if body == "" {
			return nil
		}
	}
	text, err := p.text(definition.Kind, textBody, body, whyHidden(definition.Secure))
	definition.Text = text
	return err
}

func (p *definitionPuller) procedures(ctx context.Context, dbName string) ([]Definition, error) {
	rows, err := p.query(ctx, fmt.Sprintf(
		`SELECT PROCEDURE_SCHEMA AS "schema_name", PROCEDURE_NAME AS "name", ARGUMENT_SIGNATURE AS "signature",
       DATA_TYPE AS "returns", PROCEDURE_LANGUAGE AS "language", PROCEDURE_DEFINITION AS "definition", %s AS "altered"
FROM %s.INFORMATION_SCHEMA.PROCEDURES`, utcOf("LAST_ALTERED"), quoteIdent(dbName)))
	if err != nil {
		return nil, err
	}
	return p.listed(rows, dbName, "procedure", func(row map[string]string, definition *Definition) error {
		if err := p.routine(row, definition); err != nil {
			return err
		}
		if p.choice.wants(definition.Kind) {
			was, _, same := p.previous.unchanged(*definition)
			definition.RunsAs = was.RunsAs
			if !same || was.RunsAs == "" {
				definition.RunsAs = p.runsAs(ctx, dbName, row, definition.Signature)
			}
		}
		return nil
	})
}

// runsAs is whose rights a procedure runs with, which only its own
// description says; empty where the role may not read it.
func (p *definitionPuller) runsAs(ctx context.Context, dbName string, row map[string]string, signature string) string {
	described, err := p.query(ctx, fmt.Sprintf("DESCRIBE PROCEDURE %s.%s.%s%s",
		quoteIdent(dbName), quoteIdent(getFieldCI(row, "schema_name")), quoteIdent(getFieldCI(row, "name")), signature))
	if err != nil {
		return ""
	}
	for _, property := range described {
		if strings.EqualFold(getFieldCI(property, "property"), "execute as") {
			switch strings.ToUpper(getFieldCI(property, "value")) {
			case "OWNER":
				return "owner"
			case "":
				return ""
			case "CALLER":
				return "caller"
			default:
				return "other"
			}
		}
	}
	return ""
}

func (p *definitionPuller) functions(ctx context.Context, dbName string) ([]Definition, error) {
	rows, err := p.query(ctx, fmt.Sprintf(
		`SELECT FUNCTION_SCHEMA AS "schema_name", FUNCTION_NAME AS "name", ARGUMENT_SIGNATURE AS "signature",
       DATA_TYPE AS "returns", IFF(IS_EXTERNAL = 'YES', 'EXTERNAL', FUNCTION_LANGUAGE) AS "language", IS_SECURE AS "secure",
       FUNCTION_DEFINITION AS "definition", %s AS "altered"
FROM %s.INFORMATION_SCHEMA.FUNCTIONS`, utcOf("LAST_ALTERED"), quoteIdent(dbName)))
	if err != nil {
		return nil, err
	}
	return p.listed(rows, dbName, "function", p.routine)
}

func (p *definitionPuller) tasks(ctx context.Context, dbName string) ([]Definition, error) {
	rows, err := p.show(ctx, "TASKS", dbName)
	if err != nil {
		return nil, err
	}
	return p.listed(rows, dbName, "task", func(row map[string]string, definition *Definition) error {
		started := strings.EqualFold(getFieldCI(row, "state"), "started")
		definition.Started = &started
		definition.Schedule = getFieldCI(row, "schedule")
		definition.After = predecessorsOf(getFieldCI(row, "predecessors"))
		if p.choice.wants(definition.Kind) {
			definition.Condition = getFieldCI(row, "condition")
		}
		text, err := p.text(definition.Kind, textBody, getFieldCI(row, "definition"), whyNotGranted)
		definition.Text = text
		return err
	})
}

func (p *definitionPuller) alerts(ctx context.Context, dbName string) ([]Definition, error) {
	rows, err := p.show(ctx, "ALERTS", dbName)
	if err != nil {
		return nil, err
	}
	return p.listed(rows, dbName, "alert", func(row map[string]string, definition *Definition) error {
		started := strings.EqualFold(getFieldCI(row, "state"), "started")
		definition.Started = &started
		definition.Schedule = getFieldCI(row, "schedule")
		if p.choice.wants(definition.Kind) {
			definition.Condition = getFieldCI(row, "condition")
		}
		text, err := p.text(definition.Kind, textBody, getFieldCI(row, "action"), whyNotGranted)
		definition.Text = text
		return err
	})
}

func (p *definitionPuller) streams(ctx context.Context, dbName string) ([]Definition, error) {
	rows, err := p.show(ctx, "STREAMS", dbName)
	if err != nil {
		return nil, err
	}
	return p.listed(rows, dbName, "stream", func(row map[string]string, definition *Definition) error {
		definition.Source, definition.Mode = getFieldCI(row, "table_name"), getFieldCI(row, "mode")
		return nil
	})
}

func (p *definitionPuller) pipes(ctx context.Context, dbName string) ([]Definition, error) {
	rows, err := p.query(ctx, fmt.Sprintf(
		`SELECT PIPE_SCHEMA AS "schema_name", PIPE_NAME AS "name", DEFINITION AS "definition",
       IS_AUTOINGEST_ENABLED AS "auto_ingest", %s AS "altered"
FROM %s.INFORMATION_SCHEMA.PIPES`, utcOf("LAST_ALTERED"), quoteIdent(dbName)))
	if err != nil {
		return nil, err
	}
	return p.listed(rows, dbName, "pipe", func(row map[string]string, definition *Definition) error {
		definition.AutoIngest = said(getFieldCI(row, "auto_ingest"))
		text, err := p.text(definition.Kind, textBody, getFieldCI(row, "definition"), whyNotGranted)
		definition.Text = text
		return err
	})
}

func (p *definitionPuller) externalTables(ctx context.Context, dbName string) ([]Definition, error) {
	rows, err := p.query(ctx, fmt.Sprintf(
		`SELECT TABLE_SCHEMA AS "schema_name", TABLE_NAME AS "name", LOCATION AS "location",
       COALESCE(FILE_FORMAT_NAME, FILE_FORMAT_TYPE) AS "format", %s AS "altered"
FROM %s.INFORMATION_SCHEMA.EXTERNAL_TABLES`, utcOf("COALESCE(LAST_DDL, LAST_ALTERED)"), quoteIdent(dbName)))
	if err != nil {
		return nil, err
	}
	return p.listed(rows, dbName, "external_table", func(row map[string]string, definition *Definition) error {
		definition.Location, definition.Format = getFieldCI(row, "location"), getFieldCI(row, "format")
		return nil
	})
}

func (p *definitionPuller) stages(ctx context.Context, dbName string) ([]Definition, error) {
	rows, err := p.show(ctx, "STAGES", dbName)
	if err != nil {
		return nil, err
	}
	return p.listed(rows, dbName, "stage", func(row map[string]string, definition *Definition) error {
		definition.URL, definition.HasCredentials = getFieldCI(row, "url"), said(getFieldCI(row, "has_credentials"))
		return nil
	})
}

func (p *definitionPuller) sequences(ctx context.Context, dbName string) ([]Definition, error) {
	rows, err := p.query(ctx, fmt.Sprintf(
		`SELECT SEQUENCE_SCHEMA AS "schema_name", SEQUENCE_NAME AS "name", TO_VARCHAR(START_VALUE) AS "start_value",
       TO_VARCHAR("INCREMENT") AS "increment", %s AS "altered"
FROM %s.INFORMATION_SCHEMA.SEQUENCES`, utcOf("LAST_ALTERED"), quoteIdent(dbName)))
	if err != nil {
		return nil, err
	}
	return p.listed(rows, dbName, "sequence", func(row map[string]string, definition *Definition) error {
		definition.Start, definition.Increment = getFieldCI(row, "start_value"), getFieldCI(row, "increment")
		return nil
	})
}

// parametersOf reads an argument signature, `(A NUMBER, B VARCHAR)`.
func parametersOf(signature string) []DefinitionParameter {
	signature = strings.TrimSpace(signature)
	signature = strings.TrimSuffix(strings.TrimPrefix(signature, "("), ")")
	var parameters []DefinitionParameter
	add := func(part string) {
		if part = strings.TrimSpace(part); part == "" {
			return
		}
		name, dataType := "", part
		if strings.HasPrefix(part, `"`) {
			// A quote in a quoted name is written twice.
			for at := 1; at < len(part); at++ {
				if part[at] != '"' {
					continue
				}
				if at+1 < len(part) && part[at+1] == '"' {
					at++
					continue
				}
				name, dataType = strings.ReplaceAll(part[1:at], `""`, `"`), part[at+1:]
				break
			}
		} else if before, after, two := strings.Cut(part, " "); two {
			name, dataType = before, after
		}
		parameters = append(parameters, DefinitionParameter{Name: name, Type: strings.TrimSpace(dataType)})
	}
	depth, from, quoted := 0, 0, false
	for at, char := range signature {
		switch {
		case char == '"':
			quoted = !quoted
		case quoted:
		case char == '(':
			depth++
		case char == ')':
			depth--
		case char == ',' && depth == 0:
			add(signature[from:at])
			from = at + 1
		}
	}
	add(signature[from:])
	return parameters
}

// predecessorsOf reads the tasks a task runs after, which SHOW gives as a
// JSON array.
func predecessorsOf(given string) []string {
	if given == "" {
		return nil
	}
	var names []string
	if err := json.Unmarshal([]byte(given), &names); err != nil {
		return []string{given}
	}
	return names
}
