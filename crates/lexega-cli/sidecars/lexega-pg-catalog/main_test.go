// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
	"testing"
)

func TestWhereItConnects(t *testing.T) {
	t.Setenv("PGPASSWORD", "p@ss/word")
	for _, c := range []struct {
		argv           []string
		database, mode string
	}{
		{[]string{"--server", "db.example.com", "--user", "reader", "--database", "shop"}, "shop", "verify-full"},
		{[]string{"--server", "db.example.com", "--user", "reader", "--trust-server-cert"}, "", "require"},
		{[]string{"--server", "db.example.com", "--user", "reader", "--encrypt", "disable", "--trust-server-cert"}, "", "disable"},
	} {
		args, err := parsePullArgs(append([]string{"--out", "-"}, c.argv...))
		if err != nil {
			t.Fatal(err)
		}
		at, err := buildURL(args, "")
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(at)
		if err != nil {
			t.Fatal(err)
		}
		if password, _ := u.User.Password(); password != "p@ss/word" || u.Host != "db.example.com:5432" ||
			u.Path != "/"+c.database || u.Query().Get("sslmode") != c.mode {
			t.Errorf("%v: got host %s, path %s, sslmode %s", c.argv, u.Host, u.Path, u.Query().Get("sslmode"))
		}
	}
}

func TestAConnectionStringKeepsWhatItSays(t *testing.T) {
	t.Setenv("AT", "postgres://ana:pw@db.example.com:6432/shop?sslmode=require")
	args, err := parsePullArgs([]string{"--out", "-", "--connection-string-env", "AT"})
	if err != nil {
		t.Fatal(err)
	}
	at, err := buildURL(args, "other")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(at)
	if u.Host != "db.example.com:6432" || u.Path != "/other" || u.Query().Get("sslmode") != "require" {
		t.Errorf("got host %s, path %s, sslmode %s", u.Host, u.Path, u.Query().Get("sslmode"))
	}
	t.Setenv("AT", "host=db password=hunter2")
	if _, err := buildURL(args, ""); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("a string that is no URL gave %v", err)
	}
}

func TestSearchPath(t *testing.T) {
	for path, want := range map[string][]string{
		``:                             nil,
		`"$user", public`:              {"$user", "public"},
		`"Odd Schema", stg`:            {"Odd Schema", "stg"},
		`stg,"say ""hi"", twice",mart`: {"stg", `say "hi", twice`, "mart"},
	} {
		if got := searchPath(path); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q, want %q", path, got, want)
		}
	}
}

func TestWhenATriggerFires(t *testing.T) {
	for bits, want := range map[int]string{
		1 | 4 | 16:  "after INSERT UPDATE",
		1 | 2 | 8:   "before DELETE",
		1 | 64 | 16: "instead_of UPDATE",
		32:          "after TRUNCATE",
	} {
		timing, events := triggerFires(bits)
		if got := timing + " " + strings.Join(events, " "); got != want {
			t.Errorf("%d: got %s, want %s", bits, got, want)
		}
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
