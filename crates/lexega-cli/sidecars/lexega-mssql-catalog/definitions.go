// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

package main

// What a SQL Server holds of its views, routines, triggers, synonyms,
// sequences, external tables and Agent jobs.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"

	mssql "github.com/microsoft/go-mssqldb"
)

// definitionPuller reads definitions into texts.
type definitionPuller struct {
	db *sql.DB
	*definitionsFound
}

// inDatabase runs q with dbName as its database, which the functions that
// ask about an object by its id need.
func (p *definitionPuller) inDatabase(ctx context.Context, dbName, q string) ([]map[string]string, error) {
	return queryRows(ctx, p.db, fmt.Sprintf(
		"EXEC %s.sys.sp_executesql N'%s'", bracketQuote(dbName), strings.ReplaceAll(q, "'", "''")))
}

func definitionName(dbName, schema, name string) DefinitionName {
	database, schemaIdent := mssqlIdent(dbName), mssqlIdent(schema)
	return DefinitionName{Database: &database, Schema: &schemaIdent, Name: mssqlIdent(name)}
}

// whyNoText tells an encrypted module from one the login may not read: the
// server gives NULL for both.
func whyNoText(isEncrypted string) string {
	if isEncrypted == "1" {
		return whyEncrypted
	}
	return whyNotGranted
}

// moduleKind is the kind of an object by its sys.objects type, and whether
// its body is SQL.
func moduleKind(objectType string) (kind string, isSQL bool) {
	switch strings.TrimSpace(objectType) {
	case "V":
		return "view", true
	case "P":
		return "procedure", true
	case "FN", "IF", "TF":
		return "function", true
	case "TR":
		return "trigger", true
	case "PC":
		return "procedure", false
	case "FS", "FT", "AF":
		return "function", false
	case "TA":
		return "trigger", false
	default:
		return "", false
	}
}

func runsAs(principal string) string {
	switch principal {
	case "":
		return "caller"
	case "-2":
		return "owner"
	default:
		return "other"
	}
}

// typeName writes a column or parameter type as SQL does. max_length is in
// bytes, two to a character for the n-types, and -1 for max.
func typeName(name, maxLength, precision, scale string) string {
	switch strings.ToLower(name) {
	case "varchar", "char", "varbinary", "binary", "nvarchar", "nchar":
		length, err := strconv.Atoi(maxLength)
		if err != nil {
			return name
		}
		if length == -1 {
			return name + "(max)"
		}
		if strings.HasPrefix(strings.ToLower(name), "n") {
			length /= 2
		}
		return fmt.Sprintf("%s(%d)", name, length)
	case "decimal", "numeric":
		return fmt.Sprintf("%s(%s,%s)", name, precision, scale)
	default:
		return name
	}
}

// A time the server keeps in its own zone, as RFC 3339 in UTC.
const utcOf = "CONVERT(varchar(33), DATEADD(minute, DATEDIFF(minute, GETDATE(), GETUTCDATE()), %s), 126) + 'Z'"

func (p *definitionPuller) database(ctx context.Context, dbName string) error {
	modules, err := p.inDatabase(ctx, dbName, fmt.Sprintf(
		`SELECT o.object_id, s.name AS schema_name, o.name AS object_name, o.type,
       CAST(m.is_schema_bound AS int) AS is_schema_bound, m.execute_as_principal_id,
       OBJECTPROPERTY(o.object_id, 'IsEncrypted') AS is_encrypted, %s AS altered
FROM sys.objects o
JOIN sys.schemas s ON s.schema_id = o.schema_id
LEFT JOIN sys.sql_modules m ON m.object_id = o.object_id
WHERE o.type IN ('V', 'P', 'FN', 'IF', 'TF', 'TR', 'PC', 'FS', 'FT', 'AF', 'TA') AND o.is_ms_shipped = 0`,
		fmt.Sprintf(utcOf, "o.modify_date")))
	if err != nil {
		return fmt.Errorf("modules: %w", err)
	}
	parameters, returns, err := p.parameters(ctx, dbName)
	if err != nil {
		return fmt.Errorf("parameters: %w", err)
	}
	triggers, err := p.triggers(ctx, dbName)
	if err != nil {
		return fmt.Errorf("triggers: %w", err)
	}
	modules = p.schemas.of(modules, dbName, "schema_name")
	texts, err := p.moduleTexts(ctx, dbName, modules)
	if err != nil {
		return fmt.Errorf("texts: %w", err)
	}
	for _, row := range modules {
		kind, isSQL := moduleKind(getField(row, "type"))
		if kind == "" {
			continue
		}
		id := getField(row, "object_id")
		definition := Definition{
			Name:        definitionName(dbName, getField(row, "schema_name"), getField(row, "object_name")),
			Kind:        kind,
			LastAltered: getField(row, "altered"),
		}
		if isSQL {
			definition.Text, err = p.text(kind, textStatement, texts[id], whyNoText(getField(row, "is_encrypted")))
			if err != nil {
				return err
			}
		}
		switch kind {
		case "view":
			definition.SchemaBound = getField(row, "is_schema_bound") == "1"
		case "trigger":
			trigger, known := triggers[id]
			if !known {
				// One of the database, not of a table.
				continue
			}
			definition.On, definition.Timing, definition.Events = trigger.On, trigger.Timing, trigger.Events
			definition.Enabled = trigger.Enabled
		default:
			definition.Parameters, definition.Returns = parameters[id], returns[id]
			definition.Language = "SQL"
			if !isSQL {
				definition.Language = "CLR"
			}
			if t := strings.TrimSpace(getField(row, "type")); t == "IF" || t == "TF" || t == "FT" {
				definition.Returns = "TABLE"
			}
			definition.RunsAs = runsAs(getField(row, "execute_as_principal_id"))
		}
		p.found = append(p.found, definition)
	}
	return p.others(ctx, dbName)
}

// textsAtOnce is how many texts one query asks for by name.
const textsAtOnce = 500

// moduleTexts gives, by object id, the text of each module the choice wants:
// that of the earlier snapshot where the module has not changed since.
func (p *definitionPuller) moduleTexts(ctx context.Context, dbName string, modules []map[string]string) (map[string]string, error) {
	texts := map[string]string{}
	var changed []string
	for _, row := range modules {
		kind, isSQL := moduleKind(getField(row, "type"))
		if !isSQL || !p.choice.wants(kind) {
			continue
		}
		id := getField(row, "object_id")
		_, text, same := p.previous.unchanged(Definition{
			Name:        definitionName(dbName, getField(row, "schema_name"), getField(row, "object_name")),
			Kind:        kind,
			LastAltered: getField(row, "altered"),
		})
		if same {
			texts[id] = text
		} else {
			changed = append(changed, id)
		}
	}
	if len(texts) > 0 {
		progressf("  %s: %d texts unchanged, %d to read", dbName, len(texts), len(changed))
	}
	for from := 0; from < len(changed); from += textsAtOnce {
		ids := changed[from:min(from+textsAtOnce, len(changed))]
		rows, err := p.inDatabase(ctx, dbName,
			"SELECT object_id, definition FROM sys.sql_modules WHERE object_id IN ("+strings.Join(ids, ", ")+")")
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			texts[getField(row, "object_id")] = getField(row, "definition")
		}
	}
	return texts, nil
}

// parameters gives, by object id, each routine's parameters in order and
// what a function returns.
func (p *definitionPuller) parameters(ctx context.Context, dbName string) (map[string][]DefinitionParameter, map[string]string, error) {
	rows, err := p.inDatabase(ctx, dbName,
		`SELECT p.object_id, p.parameter_id, p.name, t.name AS type_name, p.max_length, p.precision, p.scale,
       CAST(p.is_output AS int) AS is_output
FROM sys.parameters p
JOIN sys.objects o ON o.object_id = p.object_id AND o.is_ms_shipped = 0
JOIN sys.types t ON t.user_type_id = p.user_type_id
ORDER BY p.object_id, p.parameter_id`)
	if err != nil {
		return nil, nil, err
	}
	parameters, returns := map[string][]DefinitionParameter{}, map[string]string{}
	for _, row := range rows {
		id := getField(row, "object_id")
		dataType := typeName(getField(row, "type_name"), getField(row, "max_length"), getField(row, "precision"), getField(row, "scale"))
		if getField(row, "parameter_id") == "0" {
			returns[id] = dataType
			continue
		}
		parameters[id] = append(parameters[id], DefinitionParameter{
			Name:   getField(row, "name"),
			Type:   dataType,
			Output: getField(row, "is_output") == "1",
		})
	}
	return parameters, returns, nil
}

func (p *definitionPuller) triggers(ctx context.Context, dbName string) (map[string]Definition, error) {
	rows, err := p.inDatabase(ctx, dbName,
		`SELECT t.object_id, s.name AS schema_name, o.name AS table_name, CAST(t.is_disabled AS int) AS is_disabled,
       CAST(t.is_instead_of_trigger AS int) AS is_instead_of, e.type_desc
FROM sys.triggers t
JOIN sys.objects o ON o.object_id = t.parent_id
JOIN sys.schemas s ON s.schema_id = o.schema_id
LEFT JOIN sys.trigger_events e ON e.object_id = t.object_id
WHERE t.parent_class = 1
ORDER BY t.object_id, e.type`)
	if err != nil {
		return nil, err
	}
	triggers := map[string]Definition{}
	for _, row := range rows {
		id := getField(row, "object_id")
		trigger, seen := triggers[id]
		if !seen {
			trigger.On = bracketQuote(getField(row, "schema_name")) + "." + bracketQuote(getField(row, "table_name"))
			trigger.Timing = "after"
			if getField(row, "is_instead_of") == "1" {
				trigger.Timing = "instead_of"
			}
			trigger.Events = []string{}
			enabled := getField(row, "is_disabled") != "1"
			trigger.Enabled = &enabled
		}
		if event := getField(row, "type_desc"); event != "" {
			trigger.Events = append(trigger.Events, event)
		}
		triggers[id] = trigger
	}
	return triggers, nil
}

// others adds the objects that have no SQL of their own.
func (p *definitionPuller) others(ctx context.Context, dbName string) error {
	synonyms, err := p.inDatabase(ctx, dbName, fmt.Sprintf(
		`SELECT s.name AS schema_name, y.name AS object_name, y.base_object_name, %s AS altered
FROM sys.synonyms y JOIN sys.schemas s ON s.schema_id = y.schema_id`, fmt.Sprintf(utcOf, "y.modify_date")))
	if err != nil {
		return fmt.Errorf("synonyms: %w", err)
	}
	for _, row := range p.schemas.of(synonyms, dbName, "schema_name") {
		p.found = append(p.found, Definition{
			Name:        definitionName(dbName, getField(row, "schema_name"), getField(row, "object_name")),
			Kind:        "synonym",
			StandsFor:   getField(row, "base_object_name"),
			LastAltered: getField(row, "altered"),
		})
	}
	sequences, err := p.inDatabase(ctx, dbName, fmt.Sprintf(
		`SELECT s.name AS schema_name, q.name AS object_name, CAST(q.start_value AS varchar(40)) AS start_value,
       CAST(q.increment AS varchar(40)) AS increment, %s AS altered
FROM sys.sequences q JOIN sys.schemas s ON s.schema_id = q.schema_id`, fmt.Sprintf(utcOf, "q.modify_date")))
	if err != nil {
		return fmt.Errorf("sequences: %w", err)
	}
	for _, row := range p.schemas.of(sequences, dbName, "schema_name") {
		p.found = append(p.found, Definition{
			Name:        definitionName(dbName, getField(row, "schema_name"), getField(row, "object_name")),
			Kind:        "sequence",
			Start:       getField(row, "start_value"),
			Increment:   getField(row, "increment"),
			LastAltered: getField(row, "altered"),
		})
	}
	// A server without the feature has none of these views.
	external, err := p.inDatabase(ctx, dbName, fmt.Sprintf(
		`SELECT s.name AS schema_name, e.name AS object_name, e.location, d.name AS source_name,
       d.location AS source_location, f.name AS format_name, %s AS altered
FROM sys.external_tables e
JOIN sys.schemas s ON s.schema_id = e.schema_id
LEFT JOIN sys.external_data_sources d ON d.data_source_id = e.data_source_id
LEFT JOIN sys.external_file_formats f ON f.file_format_id = e.file_format_id`, fmt.Sprintf(utcOf, "e.modify_date")))
	if err != nil {
		progressf("  %s: external tables not read: %v", dbName, err)
		return nil
	}
	for _, row := range p.schemas.of(external, dbName, "schema_name") {
		p.found = append(p.found, Definition{
			Name:        definitionName(dbName, getField(row, "schema_name"), getField(row, "object_name")),
			Kind:        "external_table",
			Location:    strings.TrimRight(getField(row, "source_location"), "/") + "/" + strings.TrimLeft(getField(row, "location"), "/"),
			Format:      getField(row, "format_name"),
			LastAltered: getField(row, "altered"),
		})
	}
	return nil
}

// jobs adds the Agent's jobs that run in one of databases, or every job where
// databases is nil. The Agent's own procedures are asked, since its tables
// answer nobody but an administrator.
func (p *definitionPuller) jobs(ctx context.Context, databases []string) error {
	jobs, err := queryRows(ctx, p.db, "EXEC msdb.dbo.sp_help_job")
	if err != nil {
		var refused mssql.Error
		if errors.As(err, &refused) && refused.Number == 2812 {
			progressf("This server has no Agent.")
			return nil
		}
		progressf("warning: the Agent's jobs were not read (%v). The login needs the SQLAgentReaderRole in msdb.", err)
		p.unread = append(p.unread, UnreadDefinitions{Kind: "agent_job", Why: whyNotGranted})
		return nil
	}
	for _, job := range jobs {
		name := getField(job, "name")
		argument := " @job_name = N'" + strings.ReplaceAll(name, "'", "''") + "'"
		steps, err := queryRows(ctx, p.db, "EXEC msdb.dbo.sp_help_jobstep"+argument)
		if err != nil {
			return fmt.Errorf("steps of job %s: %w", name, err)
		}
		schedules, err := queryRows(ctx, p.db, "EXEC msdb.dbo.sp_help_jobschedule"+argument)
		if err != nil {
			return fmt.Errorf("schedules of job %s: %w", name, err)
		}
		enabled := getField(job, "enabled") == "1"
		definition := Definition{Name: DefinitionName{Name: mssqlIdent(name)}, Kind: "agent_job", Enabled: &enabled}
		selected := databases == nil
		for _, row := range steps {
			step, err := p.step(row)
			if err != nil {
				return err
			}
			selected = selected || matchesAnyCI(step.Database, databases)
			definition.Steps = append(definition.Steps, step)
		}
		for _, row := range schedules {
			definition.Schedules = append(definition.Schedules, scheduleInWords(row))
		}
		if selected {
			p.found = append(p.found, definition)
		}
	}
	return nil
}

// step reads a job's step. Only a T-SQL one keeps its text: another's is a
// program or a command line, which may hold a password.
func (p *definitionPuller) step(row map[string]string) (JobStep, error) {
	step := JobStep{Name: getField(row, "step_name"), Subsystem: getField(row, "subsystem")}
	if !strings.EqualFold(step.Subsystem, "TSQL") {
		return step, nil
	}
	step.Database = getField(row, "database_name")
	text, err := p.text("agent_job", textStatement, getField(row, "command"), whyNotGranted)
	step.Text = text
	return step, err
}

// scheduleInWords says when a schedule runs, from the numbers the Agent
// keeps of it.
func scheduleInWords(row map[string]string) string {
	number := func(field string) int {
		n, _ := strconv.Atoi(getField(row, field))
		return n
	}
	clock := func(field string) string {
		t := number(field)
		return fmt.Sprintf("%02d:%02d", t/10000, t/100%100)
	}
	every := func(n int, unit string) string {
		if n <= 1 {
			return "every " + unit
		}
		return fmt.Sprintf("every %d %ss", n, unit)
	}
	interval := number("freq_interval")
	var days string
	switch number("freq_type") {
	case 1:
		date := number("active_start_date")
		days = fmt.Sprintf("once on %04d-%02d-%02d", date/10000, date/100%100, date%100)
	case 4:
		days = every(interval, "day")
	case 8:
		var names []string
		for at, name := range []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"} {
			if interval&(1<<at) != 0 {
				names = append(names, name)
			}
		}
		days = every(number("freq_recurrence_factor"), "week") + " on " + strings.Join(names, ", ")
	case 16:
		days = fmt.Sprintf("%s on day %d", every(number("freq_recurrence_factor"), "month"), interval)
	case 32:
		which := map[int]string{1: "first", 2: "second", 4: "third", 8: "fourth", 16: "last"}[number("freq_relative_interval")]
		day := map[int]string{1: "Sunday", 2: "Monday", 3: "Tuesday", 4: "Wednesday", 5: "Thursday", 6: "Friday",
			7: "Saturday", 8: "day", 9: "weekday", 10: "weekend day"}[interval]
		days = fmt.Sprintf("%s on the %s %s", every(number("freq_recurrence_factor"), "month"), which, day)
	case 64:
		return withState("when the Agent starts", row)
	case 128:
		return withState("when the computer is idle", row)
	default:
		return withState("on a schedule of its own", row)
	}
	units := map[int]string{2: "second", 4: "minute", 8: "hour"}
	if unit, repeats := units[number("freq_subday_type")]; repeats {
		return withState(fmt.Sprintf("%s, %s from %s to %s", days, every(number("freq_subday_interval"), unit),
			clock("active_start_time"), clock("active_end_time")), row)
	}
	return withState(days+" at "+clock("active_start_time"), row)
}

func withState(words string, row map[string]string) string {
	if getField(row, "enabled") == "0" {
		return words + " (off)"
	}
	return words
}
