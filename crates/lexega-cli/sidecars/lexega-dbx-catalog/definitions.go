// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

package main

// What Unity Catalog holds of its views, streaming tables, external tables,
// functions and procedures.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

type dbxFunctionListResponse struct {
	Functions     []dbxFunctionDef `json:"functions"`
	NextPageToken string           `json:"next_page_token"`
}

func (r dbxFunctionListResponse) items() []dbxFunctionDef { return r.Functions }
func (r dbxFunctionListResponse) nextPageToken() string   { return r.NextPageToken }

type dbxFunctionDef struct {
	Name         string           `json:"name"`
	InputParams  dbxParameterList `json:"input_params"`
	DataType     string           `json:"data_type"`
	FullDataType string           `json:"full_data_type"`
	// ReturnParams are the columns of a function that returns a table.
	ReturnParams dbxParameterList `json:"return_params"`
	// RoutineBody is SQL or EXTERNAL.
	RoutineBody       string `json:"routine_body"`
	RoutineDefinition string `json:"routine_definition"`
	ExternalLanguage  string `json:"external_language"`
	SecurityType      string `json:"security_type"`
	UpdatedAt         int64  `json:"updated_at"`
	// SecurableKind is FUNCTION_PROCEDURE for a procedure.
	SecurableKind string `json:"securable_kind"`
	// Properties is a JSON object, written as a string.
	Properties string `json:"properties"`
}

type dbxParameterList struct {
	Parameters []dbxParameter `json:"parameters"`
}

type dbxParameter struct {
	Name     string `json:"name"`
	TypeText string `json:"type_text"`
	Position int    `json:"position"`
}

func (l dbxParameterList) inOrder() []DefinitionParameter {
	sort.SliceStable(l.Parameters, func(i, j int) bool { return l.Parameters[i].Position < l.Parameters[j].Position })
	var parameters []DefinitionParameter
	for _, parameter := range l.Parameters {
		parameters = append(parameters, DefinitionParameter{Name: parameter.Name, Type: parameter.TypeText})
	}
	return parameters
}

// workspaceClock keeps the time of the workspace's first answer, by its own
// clock.
type workspaceClock struct {
	next  http.RoundTripper
	first string
}

func (c *workspaceClock) RoundTrip(request *http.Request) (*http.Response, error) {
	next := c.next
	if next == nil {
		next = http.DefaultTransport
	}
	response, err := next.RoundTrip(request)
	if err == nil && c.first == "" {
		if at, err := http.ParseTime(response.Header.Get("Date")); err == nil {
			c.first = at.UTC().Format(time.RFC3339)
		}
	}
	return response, err
}

func timeOf(milliseconds int64) string {
	if milliseconds <= 0 {
		return ""
	}
	return time.UnixMilli(milliseconds).UTC().Format(time.RFC3339Nano)
}

func databricksDefinition(catalogName, schemaName, name, kind string, updatedAt int64) Definition {
	database, schema := databricksIdent(catalogName), databricksIdent(schemaName)
	return Definition{
		Name:        DefinitionName{Database: &database, Schema: &schema, Name: databricksIdent(name)},
		Kind:        kind,
		LastAltered: timeOf(updatedAt),
	}
}

// startsIn is where a text was written, by the properties kept of its object;
// nil for the object's own schema, and where they don't say.
func startsIn(properties map[string]string, prefix, catalogName, schemaName string) *DefinitionPlace {
	catalog, schema := properties[prefix+"part.0"], properties[prefix+"part.1"]
	if properties[prefix+"numParts"] != "2" || catalog == "" || schema == "" ||
		(strings.EqualFold(catalog, catalogName) && strings.EqualFold(schema, schemaName)) {
		return nil
	}
	database, within := databricksIdent(catalog), databricksIdent(schema)
	return &DefinitionPlace{Database: &database, Schema: &within}
}

// addTable adds t where it is of a kind that has a definition.
func (d *definitionsFound) addTable(catalogName, schemaName, tableName string, t dbxTableDef) error {
	var kind string
	switch strings.ToUpper(strings.TrimSpace(t.TableType)) {
	case "VIEW":
		kind = "view"
	case "MATERIALIZED_VIEW":
		kind = "materialized_view"
	case "STREAMING_TABLE":
		kind = "streaming_table"
	case "EXTERNAL":
		definition := databricksDefinition(catalogName, schemaName, tableName, "external_table", t.UpdatedAt)
		definition.Location, definition.Format = t.StorageLocation, t.DataSourceFormat
		d.found = append(d.found, definition)
		return nil
	default:
		return nil
	}
	definition := databricksDefinition(catalogName, schemaName, tableName, kind, t.UpdatedAt)
	text, err := d.text(kind, textQuery, t.ViewDefinition, whyNotGranted)
	if err != nil {
		return err
	}
	definition.Text = text
	definition.StartsIn = startsIn(t.Properties, "view.catalogAndNamespace.", catalogName, schemaName)
	d.found = append(d.found, definition)
	return nil
}

// addFunctions adds the functions and procedures of a schema. Those the token
// may not list are noted, once for the catalog.
func (d *definitionsFound) addFunctions(
	ctx context.Context,
	client *http.Client,
	workspaceURL, token, catalogName, schemaName string,
) error {
	functions, err := databricksList[dbxFunctionDef, dbxFunctionListResponse](ctx, client, workspaceURL, token,
		"/api/2.1/unity-catalog/functions", map[string]string{
			"catalog_name": catalogName,
			"schema_name":  schemaName,
			"max_results":  serverPageLength,
		})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		progressf("  %s.%s: warning: functions not read: %v", catalogName, schemaName, err)
		why := whyNotPulled
		var refused *databricksError
		if errors.As(err, &refused) && (refused.status == http.StatusForbidden || refused.status == http.StatusNotFound) {
			why = whyNotGranted
		}
		database := databricksIdent(catalogName)
		if last := len(d.unread) - 1; last < 0 || d.unread[last].Database.Name != catalogName {
			d.unread = append(d.unread, UnreadDefinitions{Kind: "function", Database: &database, Why: why})
		}
		return nil
	}
	partly, whyPartly := 0, error(nil)
	for _, function := range functions {
		if function.Name == "" {
			continue
		}
		// The list leaves out the parameters and the columns returned.
		whole, err := databricksGET[dbxFunctionDef](ctx, client, workspaceURL, token,
			"/api/2.1/unity-catalog/functions/"+url.PathEscape(catalogName+"."+schemaName+"."+function.Name), nil)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			partly, whyPartly = partly+1, err
		case whole.Name != "":
			function = whole
		}
		kind := "function"
		if strings.EqualFold(function.SecurableKind, "FUNCTION_PROCEDURE") {
			kind = "procedure"
		}
		definition := databricksDefinition(catalogName, schemaName, function.Name, kind, function.UpdatedAt)
		definition.Parameters = function.InputParams.inOrder()
		// Of a procedure it is VOID.
		if kind == "function" {
			definition.Returns = function.FullDataType
		}
		if columns := function.ReturnParams.inOrder(); len(columns) > 0 {
			written := make([]string, len(columns))
			for at, column := range columns {
				written[at] = column.Name + " " + column.Type
			}
			definition.Returns = "TABLE (" + strings.Join(written, ", ") + ")"
		} else if definition.Returns == "" && kind == "function" {
			definition.Returns = function.DataType
		}
		definition.Language = "SQL"
		if strings.EqualFold(function.RoutineBody, "EXTERNAL") {
			definition.Language = strings.ToUpper(function.ExternalLanguage)
		}
		switch strings.ToUpper(function.SecurityType) {
		case "DEFINER":
			definition.RunsAs = "owner"
		case "INVOKER":
			definition.RunsAs = "caller"
		}
		if function.Properties != "" {
			var properties map[string]string
			if err := json.Unmarshal([]byte(function.Properties), &properties); err != nil {
				partly, whyPartly = partly+1, err
			}
			definition.StartsIn = startsIn(properties, "catalogAndNamespace.", catalogName, schemaName)
		}
		definition.Text, err = d.text(kind, textBody, function.RoutineDefinition, whyNotGranted)
		if err != nil {
			return err
		}
		d.found = append(d.found, definition)
	}
	if partly > 0 {
		progressf("  %s.%s: warning: %d functions not read whole, such as their parameters: %v", catalogName, schemaName, partly, whyPartly)
	}
	return nil
}
