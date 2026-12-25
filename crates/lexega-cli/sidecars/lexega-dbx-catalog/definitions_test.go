// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// definitionsWorkspace answers with one schema of each kind of object, the
// functions in two pages with an empty one between them.
func definitionsWorkspace(t *testing.T, functions int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		w.Header().Set("Date", "Tue, 22 Dec 2026 19:00:00 GMT")
		w.Header().Set("Content-Type", "application/json")
		respond := func(body string) { w.Write([]byte(body)) }
		switch {
		case r.URL.Path == "/api/2.1/unity-catalog/schemas":
			respond(`{"schemas": [{"name": "information_schema"}, {"name": "mart"}]}`)
		case r.URL.Path == "/api/2.1/unity-catalog/tables" && q.Get("schema_name") == "mart":
			respond(`{"tables": [
				{"name": "contacts", "table_type": "VIEW", "view_definition": "SELECT 1", "updated_at": 1766430000123, "properties": {
					"view.catalogAndNamespace.numParts": "2", "view.catalogAndNamespace.part.0": "shop", "view.catalogAndNamespace.part.1": "mart"}},
				{"name": "far", "table_type": "VIEW", "view_definition": "SELECT 3", "properties": {
					"view.catalogAndNamespace.numParts": "2", "view.catalogAndNamespace.part.0": "shop", "view.catalogAndNamespace.part.1": "stg"}},
				{"name": "seen", "table_type": "VIEW", "browse_only": true},
				{"name": "totals", "table_type": "MATERIALIZED_VIEW", "view_definition": "SELECT 2"},
				{"name": "arrivals", "table_type": "STREAMING_TABLE"},
				{"name": "raw", "table_type": "EXTERNAL", "storage_location": "s3://landing/raw", "data_source_format": "PARQUET"},
				{"name": "measures", "table_type": "METRIC_VIEW", "view_definition": "version: 0.1"},
				{"name": "orders", "table_type": "MANAGED"}]}`)
		// What the list leaves out, the table itself gives.
		case strings.HasSuffix(r.URL.Path, "/tables/shop.mart.arrivals"):
			respond(`{"name": "arrivals", "table_type": "STREAMING_TABLE", "view_definition": "SELECT * FROM STREAM raw"}`)
		case r.URL.Path == "/api/2.1/unity-catalog/tables":
			respond(`{"tables": [{"name": "columns", "table_type": "VIEW", "view_definition": "SELECT 9"}]}`)
		case r.URL.Path == "/api/2.1/unity-catalog/functions" && functions != http.StatusOK:
			w.WriteHeader(functions)
			respond(`{"message": "no"}`)
		case r.URL.Path == "/api/2.1/unity-catalog/functions" && q.Get("schema_name") == "mart":
			switch q.Get("page_token") {
			case "":
				respond(`{"functions": [{"name": "clean", "securable_kind": "FUNCTION_STANDARD", "routine_body": "SQL",
					"routine_definition": "lower(e)", "security_type": "DEFINER", "full_data_type": "STRING"}], "next_page_token": "f2"}`)
			case "f2":
				respond(`{"next_page_token": "f3"}`)
			case "f3":
				respond(`{"functions": [
					{"name": "guess", "routine_body": "EXTERNAL", "external_language": "Python", "routine_definition": "return 1", "full_data_type": "INT"},
					{"name": "kept", "routine_body": "SQL", "full_data_type": "INT", "browse_only": true},
					{"name": "many", "routine_body": "SQL", "routine_definition": "SELECT 1", "data_type": "TABLE_TYPE", "full_data_type": "(id INT)"},
					{"name": "fill", "securable_kind": "FUNCTION_PROCEDURE", "routine_body": "SQL", "external_language": "SQL",
						"routine_definition": "BEGIN SELECT 1; END", "security_type": "INVOKER", "data_type": "NULL", "full_data_type": "VOID"}]}`)
			}
		// The list leaves out what a function takes and the columns it returns.
		case strings.HasSuffix(r.URL.Path, "/functions/shop.mart.clean"):
			respond(`{"name": "clean", "securable_kind": "FUNCTION_STANDARD", "routine_body": "SQL", "routine_definition": "lower(e)",
				"security_type": "DEFINER", "full_data_type": "STRING", "input_params": {"parameters": [
					{"name": "n", "type_text": "int", "position": 1}, {"name": "e", "type_text": "string", "position": 0}]},
				"properties": "{\"catalogAndNamespace.numParts\":\"2\",\"catalogAndNamespace.part.0\":\"other\",\"catalogAndNamespace.part.1\":\"mart\"}"}`)
		case strings.HasSuffix(r.URL.Path, "/functions/shop.mart.many"):
			respond(`{"name": "many", "routine_body": "SQL", "routine_definition": "SELECT 1", "data_type": "TABLE_TYPE", "full_data_type": "(id INT)",
				"return_params": {"parameters": [{"name": "id", "type_text": "int", "position": 0}]}}`)
		case strings.HasSuffix(r.URL.Path, "/functions/shop.mart.fill"):
			respond(`{"name": "fill", "securable_kind": "FUNCTION_PROCEDURE", "routine_body": "SQL", "external_language": "SQL",
				"routine_definition": "BEGIN SELECT 1; END", "security_type": "INVOKER", "data_type": "NULL", "full_data_type": "VOID",
				"input_params": {"parameters": [{"name": "days", "type_text": "int", "position": 0}]}, "properties": "{\"collation\":\"UTF8_BINARY\"}"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

var withoutDefinitions = &definitionsFound{choice: definitionChoice{none: true}}

func pullDefinitions(t *testing.T, srv *httptest.Server) *definitionsFound {
	t.Helper()
	definitions := &definitionsFound{texts: &textStore{}}
	tablesSeen := 0
	if _, _, _, _, _, err := databricksPullCatalog(
		context.Background(), srv.Client(), srv.URL, "test-token", "shop", 0, &tablesSeen, definitions); err != nil {
		t.Fatal(err)
	}
	return definitions
}

func TestEachKindOfDefinition(t *testing.T) {
	definitions := pullDefinitions(t, definitionsWorkspace(t, http.StatusOK))
	found := map[string]string{}
	for _, definition := range definitions.found {
		if definition.Name.Database.Name != "shop" || definition.Name.Schema.Name != "mart" {
			t.Errorf("placed in %+v", definition.Name)
		}
		name := definition.Name.Name.Name
		definition.Name = DefinitionName{}
		written, _ := json.Marshal(definition)
		found[name] = strings.TrimPrefix(string(written), `{"name":{"name":{"name":""}},`)
	}
	want := map[string]string{
		"contacts": `"kind":"view","text":{"is":"query","text":"SELECT 1"},"last_altered":"2025-12-22T19:00:00.123Z"}`,
		"far":      `"kind":"view","text":{"is":"query","text":"SELECT 3"},"starts_in":{"database":{"name":"shop"},"schema":{"name":"stg"}}}`,
		"seen":     `"kind":"view","text":{"is":"query","unavailable":"not_granted"}}`,
		"totals":   `"kind":"materialized_view","text":{"is":"query","text":"SELECT 2"}}`,
		"arrivals": `"kind":"streaming_table","text":{"is":"query","text":"SELECT * FROM STREAM raw"}}`,
		"raw":      `"kind":"external_table","location":"s3://landing/raw","format":"PARQUET"}`,
		"clean": `"kind":"function","text":{"is":"body","text":"lower(e)"},"starts_in":{"database":{"name":"other"},"schema":{"name":"mart"}},` +
			`"parameters":[{"name":"e","type":"string"},{"name":"n","type":"int"}],"returns":"STRING","language":"SQL","runs_as":"owner"}`,
		"guess": `"kind":"function","text":{"is":"body","text":"return 1"},"returns":"INT","language":"PYTHON"}`,
		"kept":  `"kind":"function","text":{"is":"body","unavailable":"not_granted"},"returns":"INT","language":"SQL"}`,
		"fill": `"kind":"procedure","text":{"is":"body","text":"BEGIN SELECT 1; END"},` +
			`"parameters":[{"name":"days","type":"int"}],"language":"SQL","runs_as":"caller"}`,
		"many": `"kind":"function","text":{"is":"body","text":"SELECT 1"},"returns":"TABLE (id int)","language":"SQL"}`,
	}
	for name, definition := range want {
		if found[name] != definition {
			t.Errorf("%s:\n got %s\nwant %s", name, found[name], definition)
		}
	}
	if len(found) != len(want) || len(definitions.unread) != 0 {
		t.Errorf("found %v; unread %v", found, definitions.unread)
	}
}

func TestOnlyTheSchemasChosenAreRead(t *testing.T) {
	srv := definitionsWorkspace(t, http.StatusOK)
	excluded, err := parseSchemaPatterns("--exclude-schema", []string{"*.MART"})
	if err != nil {
		t.Fatal(err)
	}
	definitions := &definitionsFound{schemas: schemaFilter{exclude: excluded}, texts: &textStore{}}
	tablesSeen := 0
	db, _, _, _, _, err := databricksPullCatalog(
		context.Background(), srv.Client(), srv.URL, "test-token", "shop", 0, &tablesSeen, definitions)
	if err != nil {
		t.Fatal(err)
	}
	if len(definitions.found) != 0 || len(db.Schemas) != 1 || db.Schemas[0].Name.Name != "information_schema" {
		t.Errorf("found %+v in %+v", definitions.found, db.Schemas)
	}
}

func TestFunctionsThatAreRefusedAreSaidToBe(t *testing.T) {
	for status, why := range map[int]string{http.StatusForbidden: whyNotGranted, http.StatusInternalServerError: whyNotPulled} {
		definitions := pullDefinitions(t, definitionsWorkspace(t, status))
		if len(definitions.unread) != 1 || definitions.unread[0].Kind != "function" ||
			definitions.unread[0].Database.Name != "shop" || definitions.unread[0].Why != why {
			t.Errorf("%d: unread %+v", status, definitions.unread)
		}
	}
}

func TestTheWorkspaceClockIsRead(t *testing.T) {
	srv := definitionsWorkspace(t, http.StatusOK)
	client := srv.Client()
	clock := &workspaceClock{next: client.Transport}
	client.Transport = clock
	if _, err := databricksList[dbxNamed, dbxSchemaListResponse](
		context.Background(), client, srv.URL, "test-token", "/api/2.1/unity-catalog/schemas", nil); err != nil {
		t.Fatal(err)
	}
	if clock.first != "2026-12-22T19:00:00Z" {
		t.Errorf("got %q", clock.first)
	}
}

// The extractors are modules of their own, so what they share is a file each
// of them holds.
func TestTheSharedFileIsTheSameInEveryExtractor(t *testing.T) {
	own, err := os.ReadFile("catalogdefs.go")
	if err != nil {
		t.Fatal(err)
	}
	copies, _ := filepath.Glob("../*/catalogdefs.go")
	for _, path := range copies {
		if other, err := os.ReadFile(path); err != nil || string(other) != string(own) {
			t.Errorf("%s differs (%v)", path, err)
		}
	}
}
