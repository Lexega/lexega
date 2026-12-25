// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"archive/zip"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestScheduleInWords(t *testing.T) {
	row := func(fields ...string) map[string]string {
		out := map[string]string{"enabled": "1"}
		for i := 0; i < len(fields); i += 2 {
			out[fields[i]] = fields[i+1]
		}
		return out
	}
	for want, given := range map[string]map[string]string{
		"every day at 02:00":          row("freq_type", "4", "freq_interval", "1", "freq_subday_type", "1", "active_start_time", "20000"),
		"every 3 days at 00:05":       row("freq_type", "4", "freq_interval", "3", "active_start_time", "500"),
		"once on 2026-12-24 at 18:30": row("freq_type", "1", "active_start_date", "20261224", "active_start_time", "183000"),
		"every day, every 15 minutes from 06:00 to 23:59": row("freq_type", "4", "freq_interval", "1", "freq_subday_type", "4",
			"freq_subday_interval", "15", "active_start_time", "60000", "active_end_time", "235959"),
		"every week on Monday, Friday at 01:00": row("freq_type", "8", "freq_interval", "34", "freq_recurrence_factor", "1", "active_start_time", "10000"),
		"every month on day 1 at 04:00":         row("freq_type", "16", "freq_interval", "1", "freq_recurrence_factor", "1", "active_start_time", "40000"),
		"every 2 months on the last weekday at 04:00": row("freq_type", "32", "freq_interval", "9", "freq_relative_interval", "16",
			"freq_recurrence_factor", "2", "active_start_time", "40000"),
		"when the Agent starts (off)": row("freq_type", "64", "enabled", "0"),
	} {
		if got := scheduleInWords(given); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestTypeName(t *testing.T) {
	for want, given := range map[string][4]string{
		"varchar(200)":  {"varchar", "200", "0", "0"},
		"nvarchar(50)":  {"nvarchar", "100", "0", "0"},
		"nvarchar(max)": {"nvarchar", "-1", "0", "0"},
		"decimal(10,2)": {"decimal", "9", "10", "2"},
		"int":           {"int", "4", "10", "0"},
	} {
		if got := typeName(given[0], given[1], given[2], given[3]); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestAStepKeepsItsTextOnlyWhereItIsSQL(t *testing.T) {
	p := definitionPuller{definitionsFound: &definitionsFound{texts: &textStore{}}}
	step, err := p.step(map[string]string{"step_name": "copy", "subsystem": "PowerShell", "command": "$p = 'hunter2'"})
	if err != nil || step.Text != nil {
		t.Fatalf("a PowerShell step kept its text: %+v, %v", step, err)
	}
	step, err = p.step(map[string]string{"step_name": "fill", "subsystem": "TSQL", "database_name": "shop", "command": "exec dbo.fill"})
	if err != nil || step.Text == nil || *step.Text.Text != "exec dbo.fill" || step.Database != "shop" {
		t.Fatalf("a T-SQL step lost its text: %+v, %v", step, err)
	}
}

func TestWhyThereIsNoText(t *testing.T) {
	if whyNoText("1") != whyEncrypted || whyNoText("0") != whyNotGranted || whyNoText("") != whyNotGranted {
		t.Fatal("an encrypted module and a forbidden one are told apart by IsEncrypted alone")
	}
}

func TestDefinitionChoice(t *testing.T) {
	all, _ := parseDefinitionChoice("all")
	none, _ := parseDefinitionChoice("none")
	some, err := parseDefinitionChoice("view, Procedure")
	if err != nil || !all.wants("trigger") || none.wants("view") || !some.wants("procedure") || some.wants("trigger") {
		t.Fatalf("all %+v, none %+v, some %+v, %v", all, none, some, err)
	}
	if _, err := parseDefinitionChoice("views"); err == nil || !strings.Contains(err.Error(), "views") {
		t.Fatalf("a kind that is none was taken: %v", err)
	}
}

func TestTheStoreKeepsEachTextOnce(t *testing.T) {
	out := filepath.Join(t.TempDir(), "catalog.json")
	store, err := newTextStore(out)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := store.put(textStatement, "select 1")
	again, _ := store.put(textStatement, "select 1")
	other, _ := store.put(textBody, "select 'é'")
	if err := store.finish(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, again) || first.SHA256 != "822ae07d4783158bc1912bb623e5107cc9002d519e1143a9c200ed6ee18b6d0f" || *other.Size != 11 {
		t.Fatalf("first %+v, again %+v, other %+v", first, again, other)
	}
	archive, err := zip.OpenReader(out + ".defs")
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	if len(archive.File) != 2 || archive.File[0].Name != first.SHA256 {
		t.Fatalf("entries: %d", len(archive.File))
	}
	entry, _ := archive.File[0].Open()
	if text, _ := io.ReadAll(entry); string(text) != "select 1" {
		t.Fatalf("text: %q", text)
	}
	if info, _ := os.Stat(out + ".defs"); info.Mode().Perm() != 0o600 {
		t.Fatalf("others can read the texts: %v", info.Mode())
	}
}

func TestAStoreWithNoTextLeavesNoFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "catalog.json")
	if err := os.WriteFile(out+".defs", []byte("of an earlier pull"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := newTextStore(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.finish(); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(out + "*"); len(left) != 0 {
		t.Fatalf("left: %v", left)
	}
}

func TestATextOnStandardOutputStandsInTheSnapshot(t *testing.T) {
	store, _ := newTextStore("-")
	text, _ := store.put(textQuery, "select 1")
	written, _ := json.Marshal(text)
	if string(written) != `{"is":"query","text":"select 1"}` {
		t.Fatalf("%s", written)
	}
}

func options(t *testing.T, argv ...string) (definitionOptions, error) {
	t.Helper()
	fs := flag.NewFlagSet("pull", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	read := definitionFlags(fs)
	if err := fs.Parse(argv); err != nil {
		t.Fatal(err)
	}
	return read()
}

func TestSchemasAreChosenPartByPart(t *testing.T) {
	chosen, err := options(t, "--include-schema", "shop.mart_*", "--include-schema", "*.dbo",
		"--include-schema", `erp."Case.Kept"`, "--exclude-schema", "SHOP.*_old", "--exclude-schema", "[shop].[mart_x]")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		database, schema string
		want             bool
	}{
		{"shop", "mart_a", true},
		{"SHOP", "Mart_A", true},
		{"shop", "mart", false},
		{"shop", "stg", false},
		{"other", "dbo", true},
		{"shop", "mart_old", false},
		{"shop", "mart_x", false},
		{"erp", "Case.Kept", true},
		{"erp", "case.kept", false},
	} {
		if got := chosen.schemas.takes(c.database, c.schema); got != c.want {
			t.Errorf("%s.%s: got %v", c.database, c.schema, got)
		}
	}
	if none, _ := options(t); !none.schemas.takes("any", "thing") || !none.schemas.takesDatabase("any") {
		t.Error("without a filter every schema is read")
	}
	if one, _ := options(t, "--include-schema", "shop.*"); one.schemas.takesDatabase("erp") || !one.schemas.takesDatabase("Shop") {
		t.Error("a database none of whose schemas is chosen is not read")
	}
	for _, wrong := range []string{"mart", "a.b.c", ".mart", `shop."mart`} {
		if _, err := options(t, "--include-schema", wrong); err == nil {
			t.Errorf("%q was taken", wrong)
		}
	}
}

// earlier writes a snapshot of two procedures, and gives what an update of it
// reads.
func earlier(t *testing.T) (string, *previousDefinitions) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "catalog.json")
	d, err := newDefinitions(out, definitionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"old", "recent", "hidden"} {
		at := "2026-12-01T00:00:00Z"
		if name == "recent" {
			at = "2026-12-20T12:00:00Z"
		}
		definition := Definition{Name: definitionName("shop", "mart", name), Kind: "procedure", LastAltered: at}
		text := "create procedure " + name
		if name == "hidden" {
			text = ""
		}
		definition.Text, _ = d.text("procedure", textStatement, text, whyNotGranted)
		d.found = append(d.found, definition)
	}
	if err := d.finish(); err != nil {
		t.Fatal(err)
	}
	written, _ := json.Marshal(CatalogSnapshot{SchemaVersion: 3, ListedAt: "2026-12-21T00:00:00Z", Definitions: d.found})
	if err := os.WriteFile(out, written, 0o600); err != nil {
		t.Fatal(err)
	}
	previous, err := readPrevious(out, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(previous.close)
	return out, previous
}

func TestOnlyWhatChangedIsReadAgain(t *testing.T) {
	_, previous := earlier(t)
	procedure := func(name, at string) Definition {
		return Definition{Name: definitionName("shop", "mart", name), Kind: "procedure", LastAltered: at}
	}
	for name, c := range map[string]struct {
		given Definition
		kept  bool
	}{
		"unchanged":                    {procedure("old", "2026-12-01T00:00:00Z"), true},
		"altered since":                {procedure("old", "2026-12-21T09:00:00Z"), false},
		"altered just before the list": {procedure("recent", "2026-12-20T12:00:00Z"), false},
		"had no text":                  {procedure("hidden", "2026-12-01T00:00:00Z"), false},
		"new":                          {procedure("other", "2026-12-01T00:00:00Z"), false},
		"no time":                      {procedure("old", ""), false},
	} {
		was, text, kept := previous.unchanged(c.given)
		if kept != c.kept || kept && (text != "create procedure old" || was.Kind != "procedure") {
			t.Errorf("%s: %v, %q", name, kept, text)
		}
	}
	var none *previousDefinitions
	if _, _, kept := none.unchanged(procedure("old", "2026-12-01T00:00:00Z")); kept {
		t.Error("nothing is kept without an earlier snapshot")
	}
}

func TestASnapshotIsUpdatedInPlace(t *testing.T) {
	out, _ := earlier(t)
	d, err := newDefinitions(out, definitionOptions{update: out, overlap: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	definition := Definition{Name: definitionName("shop", "mart", "old"), Kind: "procedure", LastAltered: "2026-12-01T00:00:00Z"}
	_, text, kept := d.previous.unchanged(definition)
	if !kept {
		t.Fatal("an unchanged text was not kept")
	}
	definition.Text, _ = d.text("procedure", textStatement, text, whyNotGranted)
	d.found = append(d.found, definition)
	if err := d.finish(); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.OpenReader(out + ".defs")
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	if len(archive.File) != 1 || archive.File[0].Name != definition.Text.SHA256 {
		t.Errorf("a text no object has any more is still kept: %d", len(archive.File))
	}
}

func TestATextThatIsNotTheOneNamedIsReadAgain(t *testing.T) {
	out, _ := earlier(t)
	store, _ := newTextStore(out)
	store.put(textStatement, "another")
	if err := store.finish(); err != nil {
		t.Fatal(err)
	}
	previous, err := readPrevious(out, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer previous.close()
	if _, _, kept := previous.unchanged(Definition{
		Name: definitionName("shop", "mart", "old"), Kind: "procedure", LastAltered: "2026-12-01T00:00:00Z"}); kept {
		t.Error("kept a text its store does not hold")
	}
}

func TestAnUpdateOfNothingIsRefused(t *testing.T) {
	if _, err := readPrevious(filepath.Join(t.TempDir(), "none.json"), time.Hour); err == nil {
		t.Error("a snapshot that is not there was taken")
	}
	if _, err := options(t, "--overlap", "-1h"); err == nil {
		t.Error("a negative overlap was taken")
	}
}

// The extractors are modules of their own, so what they share is a file each
// of them holds.
func TestTheSharedFilesAreTheSameInEveryExtractor(t *testing.T) {
	for _, name := range []string{"catalogdefs.go", "databases.go"} {
		own, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		copies, _ := filepath.Glob("../*/" + name)
		for _, path := range copies {
			if other, err := os.ReadFile(path); err != nil || string(other) != string(own) {
				t.Errorf("%s differs (%v)", path, err)
			}
		}
	}
}
