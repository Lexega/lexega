// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/snowflakedb/gosnowflake"
)

type rows = []map[string]string

// account answers a query by the first of its parts the query contains.
type account struct {
	answers map[string]any
	asked   []string
}

func (a *account) query(_ context.Context, q string) (rows, error) {
	a.asked = append(a.asked, q)
	best := ""
	for part := range a.answers {
		if strings.Contains(q, part) && len(part) > len(best) {
			best = part
		}
	}
	switch answer := a.answers[best].(type) {
	case rows:
		return answer, nil
	case error:
		return nil, answer
	default:
		return nil, nil
	}
}

// pulled reads the definitions of SHOP as written in a snapshot, by name.
func pulled(t *testing.T, a *account, choice string) (map[string]string, []UnreadDefinitions) {
	t.Helper()
	kinds, err := parseDefinitionChoice(choice)
	if err != nil {
		t.Fatal(err)
	}
	p := definitionPuller{query: a.query, definitionsFound: &definitionsFound{choice: kinds, texts: &textStore{}}}
	if err := p.database(context.Background(), "SHOP"); err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, definition := range p.found {
		if definition.Name.Database.Name != "SHOP" || definition.Name.Schema.Name != "MART" {
			t.Errorf("placed in %+v", definition.Name)
		}
		name := definition.Name.Name.Name
		definition.Name = DefinitionName{}
		written, _ := json.Marshal(definition)
		found[name] = strings.TrimPrefix(string(written), `{"name":{"name":{"name":""}},`)
	}
	return found, p.unread
}

func TestEachKindOfDefinition(t *testing.T) {
	at := func(name string, fields ...string) map[string]string {
		row := map[string]string{"schema_name": "MART", "name": name}
		for i := 0; i < len(fields); i += 2 {
			row[fields[i]] = fields[i+1]
		}
		return row
	}
	a := &account{answers: map[string]any{
		"SHOW VIEWS": rows{
			at("CONTACTS", "text", "create view contacts as select 1", "is_secure", "false", "is_materialized", "false"),
			at("HIDDEN", "text", "", "is_secure", "true", "is_materialized", "false"),
			at("TOTALS", "text", "create materialized view totals as select 2", "is_secure", "false", "is_materialized", "true"),
			{"schema_name": "INFORMATION_SCHEMA", "name": "TABLES", "text": ""},
		},
		"INFORMATION_SCHEMA.VIEWS": rows{at("CONTACTS", "altered", "2026-12-01T10:00:00.000Z")},
		"SHOW DYNAMIC TABLES": rows{at("RECENT", "text", "create dynamic table recent as select 3",
			"target_lag", "1 hour", "refresh_mode", "INCREMENTAL")},
		"INFORMATION_SCHEMA.PROCEDURES": rows{
			at("LOAD", "signature", "(SINCE DATE, N NUMBER)", "returns", "VARCHAR", "language", "SQL", "definition", "begin return 'x'; end"),
			at("STAGED", "signature", "()", "returns", "VARCHAR", "language", "PYTHON", "definition", ""),
			at("KEPT", "signature", "()", "returns", "VARCHAR", "language", "SQL", "definition", ""),
		},
		`DESCRIBE PROCEDURE "SHOP"."MART"."LOAD"(DATE, NUMBER)`: rows{
			{"property": "language", "value": "SQL"}, {"property": "execute as", "value": "CALLER"}},
		"INFORMATION_SCHEMA.FUNCTIONS": rows{
			at("CLEAN", "signature", "(E VARCHAR)", "returns", "VARCHAR", "language", "SQL", "secure", "YES", "definition", ""),
		},
		"SHOW TASKS": rows{at("NIGHTLY", "definition", "call load(current_date)", "schedule", "60 MINUTE", "state", "started",
			"predecessors", `["SHOP.MART.FIRST"]`, "condition", "SYSTEM$STREAM_HAS_DATA('CHANGES')")},
		"SHOW ALERTS": rows{at("LATE", "condition", "select 1", "action", "call tell()", "schedule", "1 MINUTE", "state", "suspended")},
		"SHOW STREAMS": rows{at("CHANGES", "table_name", "SHOP.STG.CUSTOMERS", "mode", "APPEND_ONLY"),
			at("BLIND", "table_name", "", "mode", "DEFAULT")},
		"INFORMATION_SCHEMA.PIPES":           rows{at("IN", "definition", "copy into t from @s", "auto_ingest", "YES")},
		"INFORMATION_SCHEMA.EXTERNAL_TABLES": rows{at("RAW", "location", "@SHOP.MART.LANDING/raw/", "format", "PARQUET")},
		"SHOW STAGES": rows{at("LANDING", "url", "s3://landing/", "has_credentials", "Y", "type", "EXTERNAL"),
			at("INNER", "url", "", "has_credentials", "N")},
		"INFORMATION_SCHEMA.SEQUENCES": rows{at("IDS", "start_value", "1", "increment", "10")},
	}}
	found, unread := pulled(t, a, "all")
	want := map[string]string{
		"CONTACTS": `"kind":"view","text":{"is":"statement","text":"create view contacts as select 1"},"last_altered":"2026-12-01T10:00:00.000Z"}`,
		"HIDDEN":   `"kind":"view","text":{"is":"statement","unavailable":"secure"},"secure":true}`,
		"TOTALS":   `"kind":"materialized_view","text":{"is":"statement","text":"create materialized view totals as select 2"}}`,
		"RECENT": `"kind":"dynamic_table","text":{"is":"statement","text":"create dynamic table recent as select 3"},` +
			`"target_lag":"1 hour","refresh_mode":"INCREMENTAL"}`,
		"LOAD": `"kind":"procedure","signature":"(DATE, NUMBER)","text":{"is":"body","text":"begin return 'x'; end"},` +
			`"parameters":[{"name":"SINCE","type":"DATE"},{"name":"N","type":"NUMBER"}],"returns":"VARCHAR","language":"SQL","runs_as":"caller"}`,
		"STAGED": `"kind":"procedure","signature":"()","returns":"VARCHAR","language":"PYTHON"}`,
		"KEPT":   `"kind":"procedure","signature":"()","text":{"is":"body","unavailable":"not_granted"},"returns":"VARCHAR","language":"SQL"}`,
		"CLEAN": `"kind":"function","signature":"(VARCHAR)","text":{"is":"body","unavailable":"secure"},"secure":true,` +
			`"parameters":[{"name":"E","type":"VARCHAR"}],"returns":"VARCHAR","language":"SQL"}`,
		"NIGHTLY": `"kind":"task","text":{"is":"body","text":"call load(current_date)"},"schedule":"60 MINUTE",` +
			`"after":["SHOP.MART.FIRST"],"condition":"SYSTEM$STREAM_HAS_DATA('CHANGES')","started":true}`,
		"LATE":    `"kind":"alert","text":{"is":"body","text":"call tell()"},"schedule":"1 MINUTE","condition":"select 1","started":false}`,
		"CHANGES": `"kind":"stream","source":"SHOP.STG.CUSTOMERS","mode":"APPEND_ONLY"}`,
		"BLIND":   `"kind":"stream","mode":"DEFAULT"}`,
		"IN":      `"kind":"pipe","text":{"is":"body","text":"copy into t from @s"},"auto_ingest":true}`,
		"RAW":     `"kind":"external_table","location":"@SHOP.MART.LANDING/raw/","format":"PARQUET"}`,
		"LANDING": `"kind":"stage","url":"s3://landing/","has_credentials":true}`,
		"INNER":   `"kind":"stage"}`,
		"IDS":     `"kind":"sequence","start":"1","increment":"10"}`,
	}
	for name, definition := range want {
		if found[name] != definition {
			t.Errorf("%s:\n got %s\nwant %s", name, found[name], definition)
		}
	}
	if len(found) != len(want) || len(unread) != 0 {
		t.Errorf("found %d, want %d; unread %v", len(found), len(want), unread)
	}
}

func TestAConditionIsKeptOnlyWhereItsKindIsWanted(t *testing.T) {
	a := &account{answers: map[string]any{
		"SHOW ALERTS": rows{{"schema_name": "MART", "name": "LATE", "condition": "select 1", "action": "call tell()", "state": "started"}},
	}}
	found, _ := pulled(t, a, "view")
	if found["LATE"] != `"kind":"alert","text":{"is":"body","unavailable":"not_pulled"},"started":true}` {
		t.Errorf("got %s", found["LATE"])
	}
	for _, asked := range a.asked {
		if strings.Contains(asked, "DESCRIBE") {
			t.Errorf("asked for more than was wanted: %s", asked)
		}
	}
}

func TestAProcedureIsDescribedAgainOnlyWhereItChanged(t *testing.T) {
	procedure := func(name, altered string) map[string]string {
		return map[string]string{"schema_name": "MART", "name": name, "signature": "()", "language": "SQL",
			"definition": "begin end", "altered": altered}
	}
	a := &account{answers: map[string]any{
		"INFORMATION_SCHEMA.PROCEDURES": rows{procedure("OLD", "2026-12-01T00:00:00.000Z"), procedure("NEW", "2026-12-21T00:00:00.000Z")},
		"DESCRIBE PROCEDURE":            rows{{"property": "execute as", "value": "OWNER"}},
	}}
	out := filepath.Join(t.TempDir(), "catalog.json")
	for round, described := range []int{2, 1} {
		options := definitionOptions{overlap: time.Hour}
		if round == 1 {
			options.update = out
		}
		found, err := newDefinitions(out, options)
		if err != nil {
			t.Fatal(err)
		}
		a.asked = nil
		p := definitionPuller{query: a.query, definitionsFound: found}
		if err := p.database(context.Background(), "SHOP"); err != nil {
			t.Fatal(err)
		}
		if err := p.finish(); err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(strings.Join(a.asked, "\n"), "DESCRIBE"); got != described {
			t.Errorf("round %d: %d described, want %d", round, got, described)
		}
		for _, definition := range p.found {
			if definition.RunsAs != "owner" {
				t.Errorf("round %d: %s runs as %q", round, definition.Name.Name.Name, definition.RunsAs)
			}
		}
		written, _ := json.Marshal(CatalogSnapshot{ListedAt: "2026-12-20T00:00:00Z", Definitions: p.found})
		if err := os.WriteFile(out, written, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOnlyTheSchemasChosenAreRead(t *testing.T) {
	chosen, err := parseSchemaPatterns("--include-schema", []string{"shop.m*"})
	if err != nil {
		t.Fatal(err)
	}
	a := &account{answers: map[string]any{"INFORMATION_SCHEMA.SEQUENCES": rows{
		{"schema_name": "MART", "name": "IDS"}, {"schema_name": "STG", "name": "IDS"}}}}
	p := definitionPuller{query: a.query, definitionsFound: &definitionsFound{
		schemas: schemaFilter{include: chosen}, texts: &textStore{}}}
	if err := p.database(context.Background(), "SHOP"); err != nil {
		t.Fatal(err)
	}
	if len(p.found) != 1 || p.found[0].Name.Schema.Name != "MART" {
		t.Errorf("found %+v", p.found)
	}
}

func TestAKindThatIsRefusedIsSaidToBe(t *testing.T) {
	a := &account{answers: map[string]any{
		"SHOW TASKS":                    &gosnowflake.SnowflakeError{Number: 3001, Message: "Insufficient privileges"},
		"INFORMATION_SCHEMA.PROCEDURES": errors.New("the connection was reset"),
	}}
	_, unread := pulled(t, a, "all")
	database := CatalogIdent{Name: "SHOP"}
	want := []UnreadDefinitions{
		{Kind: "procedure", Database: &database, Why: whyNotPulled},
		{Kind: "task", Database: &database, Why: whyNotGranted},
	}
	if !reflect.DeepEqual(unread, want) {
		t.Errorf("got %+v", unread)
	}
}

func TestALongListingIsAskedForASchemaAtATime(t *testing.T) {
	long := make(rows, showLimit)
	for i := range long {
		long[i] = map[string]string{"schema_name": "MART", "name": "S"}
	}
	a := &account{answers: map[string]any{
		"SHOW STAGES IN DATABASE":             long,
		"SHOW SCHEMAS IN DATABASE":            rows{{"name": "INFORMATION_SCHEMA"}, {"name": "MART"}, {"name": "o\"dd"}},
		`SHOW STAGES IN SCHEMA "SHOP"."MART"`: rows{{"schema_name": "MART", "name": "LANDING"}},
	}}
	found, _ := pulled(t, a, "all")
	if len(found) != 1 || found["LANDING"] == "" {
		t.Errorf("found %v", found)
	}
	if asked := strings.Join(a.asked, "\n"); !strings.Contains(asked, `IN SCHEMA "SHOP"."o""dd"`) || strings.Contains(asked, `"INFORMATION_SCHEMA"`) {
		t.Errorf("asked %s", asked)
	}
}

func TestParametersOf(t *testing.T) {
	for given, want := range map[string][]DefinitionParameter{
		"()":                                   nil,
		"(A NUMBER, B VARCHAR)":                {{Name: "A", Type: "NUMBER"}, {Name: "B", Type: "VARCHAR"}},
		"(A NUMBER(38,0), B VECTOR(FLOAT, 3))": {{Name: "A", Type: "NUMBER(38,0)"}, {Name: "B", Type: "VECTOR(FLOAT, 3)"}},
		`("odd, name" VARCHAR)`:                {{Name: "odd, name", Type: "VARCHAR"}},
		`("a ""b""" VARCHAR)`:                  {{Name: `a "b"`, Type: "VARCHAR"}},
		"(T TABLE (X NUMBER, Y DATE))":         {{Name: "T", Type: "TABLE (X NUMBER, Y DATE)"}},
	} {
		if got := parametersOf(given); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v", given, got)
		}
	}
}

func TestPredecessors(t *testing.T) {
	for given, want := range map[string][]string{
		"":                                nil,
		"[]":                              nil,
		"[\n  \"D.S.A\",\n  \"D.S.B\"\n]": {"D.S.A", "D.S.B"},
		"D.S.A":                           {"D.S.A"},
	} {
		if got := predecessorsOf(given); len(got) != len(want) || strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%q: got %v", given, got)
		}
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
