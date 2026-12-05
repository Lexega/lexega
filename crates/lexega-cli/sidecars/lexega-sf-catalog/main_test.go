// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"encoding/json"
	"runtime/debug"
	"strings"
	"testing"
)

func TestParseIdentFilter(t *testing.T) {
	name, quoted := parse_ident_filter(`LEXEGA_DEMO`)
	if quoted {
		t.Fatalf("expected unquoted")
	}
	if name != "LEXEGA_DEMO" {
		t.Fatalf("unexpected name: %q", name)
	}

	name, quoted = parse_ident_filter(`"MyDb"`)
	if !quoted {
		t.Fatalf("expected quoted")
	}
	if name != "MyDb" {
		t.Fatalf("unexpected name: %q", name)
	}
}

func TestIdentFilterMatches(t *testing.T) {
	// Unquoted filters are case-insensitive
	if !ident_filter_matches("LEXEGA_DEMO", "lexega_demo") {
		t.Fatalf("expected match")
	}
	if !ident_filter_matches("lexega_demo", "LEXEGA_DEMO") {
		t.Fatalf("expected match")
	}

	// Quoted filters are case-sensitive
	if ident_filter_matches("LEXEGA_DEMO", `"lexega_demo"`) {
		t.Fatalf("expected no match")
	}
	if !ident_filter_matches("lexega_demo", `"lexega_demo"`) {
		t.Fatalf("expected match")
	}
}

func TestParsePullArgs(t *testing.T) {
	args, err := parsePullArgs([]string{
		"--provider", "snowflake",
		"--account", "acct",
		"--user", "someone",
		"--include-tag", "PII",
		"--out", "-",
	})
	if err != nil {
		t.Fatalf("parsePullArgs failed: %v", err)
	}
	if args.Account != "acct" || args.User != "someone" || args.Out != "-" {
		t.Fatalf("unexpected args: %+v", args)
	}
	if len(args.IncludeTags) != 1 || args.IncludeTags[0] != "PII" {
		t.Fatalf("unexpected tags: %v", args.IncludeTags)
	}

	if _, err := parsePullArgs([]string{"--user", "someone", "--out", "-"}); err == nil {
		t.Fatalf("expected error when --account is missing")
	}
}

func TestParsePullArgsProvider(t *testing.T) {
	base := []string{"--account", "acct", "--user", "someone", "--out", "-"}

	for _, provider := range [][]string{nil, {"--provider", "snowflake"}, {"--provider=SF"}} {
		if _, err := parsePullArgs(append(provider, base...)); err != nil {
			t.Fatalf("provider %v: %v", provider, err)
		}
	}

	// A Databricks run is answered with the name of its own extractor,
	// whatever order its flags come in and whether or not it names the
	// provider.
	for _, argv := range [][]string{
		{"--provider", "databricks", "--workspace-url", "https://dbc-123.cloud.databricks.com", "--token-env", "DATABRICKS_TOKEN", "--out", "-"},
		{"--workspace-url", "https://dbc-123.cloud.databricks.com", "--include-grants", "--out", "-", "--provider", "dbx"},
		{"--workspace-url", "https://dbc-123.cloud.databricks.com", "--out", "-"},
	} {
		_, err := parsePullArgs(argv)
		if err == nil || !strings.Contains(err.Error(), "lexega-dbx-catalog") {
			t.Fatalf("%v: expected a pointer to the Databricks extractor, got %v", argv, err)
		}
	}

	// A value that happens to read "provider" is not the provider flag.
	if _, err := parsePullArgs(append([]string{"--role", "provider"}, base...)); err != nil {
		t.Fatalf("--role provider: %v", err)
	}

	_, err := parsePullArgs(append([]string{"--provider", "postgresql"}, base...))
	if err == nil || !strings.Contains(err.Error(), "invalid --provider") {
		t.Fatalf("expected an invalid-provider error, got %v", err)
	}
}

// Every module linked into the program has its license in the embedded
// notices. After a dependency change, regenerate them with
// `go run ../notices.go`.
func TestNoticesCoverEveryLinkedModule(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("no build information in this binary")
	}
	for _, dep := range info.Deps {
		if !strings.Contains(thirdPartyLicenses, "  "+dep.Path+" "+dep.Version+"\n") {
			t.Errorf("%s %s is linked but missing from THIRD_PARTY_LICENSES.txt", dep.Path, dep.Version)
		}
	}
	if !strings.Contains(thirdPartyLicenses, "the Go standard library and runtime") {
		t.Errorf("Go's own license is missing from THIRD_PARTY_LICENSES.txt")
	}
}

// Columns come in the order their table declares them, and only a list
// whose every column has its position is said to be in order.
func TestInDeclaredOrder(t *testing.T) {
	col := func(name string, position int) orderedColumn {
		return orderedColumn{position: position, column: CatalogColumn{Name: CatalogIdent{Name: name}}}
	}
	names := func(columns []CatalogColumn) []string {
		out := make([]string, 0, len(columns))
		for _, c := range columns {
			out = append(out, c.Name.Name)
		}
		return out
	}
	got, inOrder := inDeclaredOrder([]orderedColumn{col("B", 2), col("A", 3), col("C", 1)})
	if !inOrder || strings.Join(names(got), ",") != "C,B,A" {
		t.Fatalf("got %v in order %v", names(got), inOrder)
	}
	got, inOrder = inDeclaredOrder([]orderedColumn{col("B", 0), col("A", 1)})
	if inOrder || strings.Join(names(got), ",") != "A,B" {
		t.Fatalf("got %v in order %v", names(got), inOrder)
	}
	if _, inOrder = inDeclaredOrder(nil); inOrder {
		t.Fatalf("an empty list is in no order")
	}
}

func TestSnowflakeConfigTurnsDriverTelemetryOff(t *testing.T) {
	cfg, err := snowflakeConfig(pullArgs{
		Account: "acme-xy12345",
		User:    "catalog_reader",
		Auth:    "externalbrowser",
	})
	if err != nil {
		t.Fatalf("snowflakeConfig: %v", err)
	}
	if !cfg.DisableTelemetry {
		t.Fatalf("the driver's telemetry must be off")
	}
}

// A role or user Snowflake stores with a lowercase letter was created
// quoted, as "Data Eng" is, and is written case-sensitive; one stored in
// upper case is not.
func TestGrantRowsMarkQuotedNamesCaseSensitive(t *testing.T) {
	quoted := CatalogIdent{Name: "Data Eng", CaseSensitive: true}
	edge, ok := roleEdgeFromRow(map[string]string{
		"parent_role": "SYSADMIN", "child_role": "Data Eng", "grant_option": "false",
	})
	if !ok || edge.ParentRole != (CatalogIdent{Name: "SYSADMIN"}) || edge.ChildRole != quoted {
		t.Fatalf("unexpected edge: %+v (%v)", edge, ok)
	}
	privilege, ok := objectPrivilegeFromRow(map[string]string{
		"role": "Data Eng", "privilege": "SELECT", "object_type": "TABLE",
		"obj_database": "DB1", "obj_schema": "PUBLIC", "obj_name": "T1",
	})
	if !ok || privilege.Role != quoted || privilege.ObjectFQN != "DB1.PUBLIC.T1" {
		t.Fatalf("unexpected privilege: %+v (%v)", privilege, ok)
	}
	assignment, ok := userRoleFromRow(map[string]string{"user_name": "jane.doe", "role_name": "Data Eng"})
	if !ok || assignment.User != (CatalogIdent{Name: "jane.doe", CaseSensitive: true}) || assignment.Role != quoted {
		t.Fatalf("unexpected assignment: %+v (%v)", assignment, ok)
	}
	got, err := json.Marshal(CatalogGrants{
		RoleHierarchy:    []CatalogRoleEdge{edge},
		ObjectPrivileges: []CatalogObjectPrivilege{privilege},
		UserRoles:        []CatalogUserRole{assignment},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"role_hierarchy":[{"parent":{"name":"SYSADMIN"},"child":{"name":"Data Eng","case_sensitive":true}}],` +
		`"object_privileges":[{"role":{"name":"Data Eng","case_sensitive":true},"privilege":"SELECT","object_type":"TABLE","object":"DB1.PUBLIC.T1"}],` +
		`"user_roles":[{"user":{"name":"jane.doe","case_sensitive":true},"role":{"name":"Data Eng","case_sensitive":true}}]}`
	if string(got) != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

// A grant row missing a name is skipped.
func TestGrantRowsWithoutANameAreSkipped(t *testing.T) {
	if _, ok := roleEdgeFromRow(map[string]string{"parent_role": "SYSADMIN"}); ok {
		t.Fatalf("an edge without a child role")
	}
	if _, ok := objectPrivilegeFromRow(map[string]string{"role": "R", "privilege": "SELECT"}); ok {
		t.Fatalf("a privilege without an object")
	}
	if _, ok := userRoleFromRow(map[string]string{"role_name": "R"}); ok {
		t.Fatalf("an assignment without a user")
	}
}
