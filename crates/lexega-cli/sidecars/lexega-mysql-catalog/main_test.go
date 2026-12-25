// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func TestHowItConnects(t *testing.T) {
	t.Setenv("MYSQL_PWD", "p@ss/word")
	for _, c := range []struct {
		argv []string
		tls  string
	}{
		{nil, "true"},
		{[]string{"--trust-server-cert"}, "skip-verify"},
		{[]string{"--encrypt", "disable", "--trust-server-cert"}, "false"},
	} {
		args, err := parsePullArgs(append([]string{"--out", "-", "--server", "db.example.com", "--user", "reader"}, c.argv...))
		if err != nil {
			t.Fatal(err)
		}
		config, err := connectionConfig(args)
		if err != nil {
			t.Fatal(err)
		}
		if config.Addr != "db.example.com:3306" || config.User != "reader" || config.Passwd != "p@ss/word" ||
			config.TLSConfig != c.tls || config.Params["transaction_read_only"] != "ON" {
			t.Errorf("%v: got %s, tls %s, %v", c.argv, config.Addr, config.TLSConfig, config.Params)
		}
	}
}

func TestAConnectionStringIsNotRepeated(t *testing.T) {
	args, err := parsePullArgs([]string{"--out", "-", "--connection-string-env", "AT"})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AT", "ana:hunter2@tcp(db.example.com:3307)/?tls=true")
	if config, err := connectionConfig(args); err != nil || config.Addr != "db.example.com:3307" || config.TLSConfig != "true" {
		t.Errorf("got %v, %v", config, err)
	}
	t.Setenv("AT", "mysql://ana:hunter2@db.example.com")
	if _, err := connectionConfig(args); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("a string of another form gave %v", err)
	}
}

func TestNamesAreWrittenSafely(t *testing.T) {
	if got, want := among([]string{"shop", `it's \ odd`}), `IN ('shop', 'it''s \\ odd')`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	if got, want := backtickQuote("a`b"), "`a``b`"; got != want {
		t.Errorf("got %s, want %s", got, want)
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
