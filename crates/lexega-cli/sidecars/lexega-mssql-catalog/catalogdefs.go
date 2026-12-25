// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

package main

// The definitions of a snapshot, and the file their texts are kept in. Every
// extractor holds this file, byte for byte: a test in each compares it with
// its neighbours'.

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

// schemaVersionWithDefinitions is the version of a snapshot that holds
// definitions.
const schemaVersionWithDefinitions = 3

type DefinitionName struct {
	Database *CatalogIdent `json:"database,omitempty"`
	Schema   *CatalogIdent `json:"schema,omitempty"`
	Name     CatalogIdent  `json:"name"`
}

type DefinitionPlace struct {
	Database *CatalogIdent `json:"database,omitempty"`
	Schema   *CatalogIdent `json:"schema,omitempty"`
}

// Definition is one object that carries SQL. Which of the fields after Text
// are set depends on Kind.
type Definition struct {
	Name        DefinitionName  `json:"name"`
	Kind        string          `json:"kind"`
	Signature   string          `json:"signature,omitempty"`
	Text        *DefinitionText `json:"text,omitempty"`
	LastAltered string          `json:"last_altered,omitempty"`
	// StartsIn is where a name in Text that gives no schema is looked up,
	// where that is not the object's own schema.
	StartsIn *DefinitionPlace `json:"starts_in,omitempty"`

	SchemaBound    bool                  `json:"schema_bound,omitempty"`
	Secure         bool                  `json:"secure,omitempty"`
	TargetLag      string                `json:"target_lag,omitempty"`
	RefreshMode    string                `json:"refresh_mode,omitempty"`
	Parameters     []DefinitionParameter `json:"parameters,omitempty"`
	Returns        string                `json:"returns,omitempty"`
	Language       string                `json:"language,omitempty"`
	RunsAs         string                `json:"runs_as,omitempty"`
	On             string                `json:"on,omitempty"`
	Timing         string                `json:"timing,omitempty"`
	Events         []string              `json:"events,omitempty"`
	Enabled        *bool                 `json:"enabled,omitempty"`
	Schedule       string                `json:"schedule,omitempty"`
	After          []string              `json:"after,omitempty"`
	Condition      string                `json:"condition,omitempty"`
	Started        *bool                 `json:"started,omitempty"`
	Source         string                `json:"source,omitempty"`
	Mode           string                `json:"mode,omitempty"`
	AutoIngest     bool                  `json:"auto_ingest,omitempty"`
	Location       string                `json:"location,omitempty"`
	Format         string                `json:"format,omitempty"`
	StandsFor      string                `json:"stands_for,omitempty"`
	Steps          []JobStep             `json:"steps,omitempty"`
	Schedules      []string              `json:"schedules,omitempty"`
	URL            string                `json:"url,omitempty"`
	HasCredentials bool                  `json:"has_credentials,omitempty"`
	Start          string                `json:"start,omitempty"`
	Increment      string                `json:"increment,omitempty"`
}

type DefinitionParameter struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Output bool   `json:"output,omitempty"`
}

type JobStep struct {
	Name      string          `json:"name"`
	Subsystem string          `json:"subsystem"`
	Database  string          `json:"database,omitempty"`
	Text      *DefinitionText `json:"text,omitempty"`
}

// DefinitionText says how much of a statement a text is (`statement`,
// `query` or `body`) and where it is: in the file beside the snapshot, here,
// or nowhere, and why.
type DefinitionText struct {
	Is          string  `json:"is"`
	SHA256      string  `json:"sha256,omitempty"`
	Size        *int    `json:"size,omitempty"`
	Text        *string `json:"text,omitempty"`
	Unavailable string  `json:"unavailable,omitempty"`
}

const (
	textStatement = "statement"
	textQuery     = "query"
	textBody      = "body"

	whyEncrypted  = "encrypted"
	whyNotGranted = "not_granted"
	whySecure     = "secure"
	whyNotPulled  = "not_pulled"
)

// UnreadDefinitions is a kind of object that could not be listed.
type UnreadDefinitions struct {
	Kind     string        `json:"kind"`
	Database *CatalogIdent `json:"database,omitempty"`
	Why      string        `json:"why"`
}

func missing(is, why string) *DefinitionText {
	return &DefinitionText{Is: is, Unavailable: why}
}

// definitionOptions are the flags of every extractor that say which schemas
// and definitions a pull reads.
type definitionOptions struct {
	choice  definitionChoice
	schemas schemaFilter
	// rights is the file what the login may do is written to, if any.
	rights string
	// update is the path of the snapshot whose texts are kept where their
	// objects have not changed.
	update  string
	overlap time.Duration
}

// definitionFlags adds the flags to fs; what it returns reads them once fs is
// parsed.
func definitionFlags(fs *flag.FlagSet) func() (definitionOptions, error) {
	choice := fs.String("definitions", "all", "")
	update := fs.String("update", "", "")
	rights := fs.String("login-rights", "", "")
	overlap := fs.Duration("overlap", 24*time.Hour, "")
	var include, exclude multiString
	fs.Var(&include, "include-schema", "")
	fs.Var(&exclude, "exclude-schema", "")
	return func() (definitionOptions, error) {
		options := definitionOptions{update: *update, overlap: *overlap, rights: *rights}
		var err error
		if options.choice, err = parseDefinitionChoice(*choice); err != nil {
			return options, err
		}
		if options.schemas.include, err = parseSchemaPatterns("--include-schema", include); err != nil {
			return options, err
		}
		if options.schemas.exclude, err = parseSchemaPatterns("--exclude-schema", exclude); err != nil {
			return options, err
		}
		if options.overlap < 0 {
			return options, fmt.Errorf("invalid --overlap: %s (expected a time such as 24h or 30m)", options.overlap)
		}
		return options, nil
	}
}

// definitionUsage describes them, but for what kinds of object a platform has
// and what --update saves on it.
func definitionUsage(what, updating string) string {
	return `Schema flags:
  --include-schema <DB.SCHEMA>  (repeatable; * and ? stand for any letters)
  --exclude-schema <DB.SCHEMA>  (repeatable)

Definition flags:
  --definitions all|none|<kinds>  SQL of ` + what + `,
                                  written to <out>.defs (default: all). Kinds are
                                  separated by commas, such as view,procedure
  --update <file.json>            ` + updating + `
  --overlap <time>                with --update, read again what changed this long
                                  before that snapshot (default: 24h)

Login flags:
  --login-rights <file.json>      also write there whether this login is an
                                  administrator, and which tables it can change

`
}

// loginRights is what the login a pull connects as may do beyond reading. It
// is written to a file of its own: a snapshot is shared, and this tells whom
// to steal a password from.
type loginRights struct {
	// Admin is what makes the login an administrator.
	Admin string `json:"admin,omitempty"`
	// Changes are the first of the tables it can change, or of the schemas
	// and databases it owns, of ChangeCount.
	Changes     []string `json:"changes,omitempty"`
	ChangeCount int      `json:"change_count"`
	// Unchecked is why some of what it may do could not be told.
	Unchecked string `json:"unchecked,omitempty"`
}

const (
	rightsNamed = 3
	// rightsTime is how long asking may take: a pull is not kept waiting.
	rightsTime = time.Minute
)

func (r *loginRights) canChange(table string) {
	r.ChangeCount++
	if len(r.Changes) < rightsNamed {
		r.Changes = append(r.Changes, table)
	}
}

func (r *loginRights) unchecked(err error) {
	if err != nil && r.Unchecked == "" {
		r.Unchecked = err.Error()
	}
}

// writeRights writes what ask finds where the options say to. A pull does not
// fail for what cannot be told of its login.
func (o definitionOptions) writeRights(ask func(context.Context, *loginRights) error) error {
	if o.rights == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), rightsTime)
	defer cancel()
	var rights loginRights
	rights.unchecked(ask(ctx, &rights))
	data, err := json.Marshal(rights)
	if err != nil {
		return err
	}
	return os.WriteFile(o.rights, data, 0o600)
}

// namePattern matches one part of a name: letter case is ignored, and * and ?
// stand for any letters, unless the pattern is quoted.
type namePattern struct {
	text   string
	quoted bool
}

func (p namePattern) matches(name string) bool {
	if p.quoted {
		return p.text == name
	}
	pattern, given := []rune(strings.ToUpper(p.text)), []rune(strings.ToUpper(name))
	at, star, from := 0, -1, 0
	for i := 0; i < len(given); {
		switch {
		case at < len(pattern) && pattern[at] == '*':
			star, from = at, i
			at++
		case at < len(pattern) && (pattern[at] == '?' || pattern[at] == given[i]):
			at++
			i++
		case star >= 0:
			from++
			at, i = star+1, from
		default:
			return false
		}
	}
	for at < len(pattern) && pattern[at] == '*' {
		at++
	}
	return at == len(pattern)
}

type schemaPattern struct{ database, schema namePattern }

// schemaFilter is the schemas a pull reads.
type schemaFilter struct{ include, exclude []schemaPattern }

func (f schemaFilter) takes(database, schema string) bool {
	for _, p := range f.exclude {
		if p.database.matches(database) && p.schema.matches(schema) {
			return false
		}
	}
	for _, p := range f.include {
		if p.database.matches(database) && p.schema.matches(schema) {
			return true
		}
	}
	return len(f.include) == 0
}

// takesDatabase says whether a schema of database may be among them.
func (f schemaFilter) takesDatabase(database string) bool {
	for _, p := range f.include {
		if p.database.matches(database) {
			return true
		}
	}
	return len(f.include) == 0
}

// of keeps the rows of database whose schema, in field, is among them.
func (f schemaFilter) of(rows []map[string]string, database, field string) []map[string]string {
	if len(f.include) == 0 && len(f.exclude) == 0 {
		return rows
	}
	var kept []map[string]string
	for _, row := range rows {
		if f.takes(database, row[field]) {
			kept = append(kept, row)
		}
	}
	return kept
}

// clause is a condition on column for the schemas of rows, by field, where a
// filter chose them; empty where every schema is read.
func (f schemaFilter) clause(column, quote string, rows []map[string]string, field string) string {
	if len(f.include) == 0 && len(f.exclude) == 0 {
		return ""
	}
	seen, names := map[string]bool{}, []string{quote + "'"}
	for _, row := range rows {
		if name := row[field]; !seen[name] {
			seen[name] = true
			names = append(names, quote+strings.ReplaceAll(name, "'", "''")+"'")
		}
	}
	return column + " IN (" + strings.Join(names, ", ") + ")"
}

func parseSchemaPatterns(flagName string, given []string) ([]schemaPattern, error) {
	var patterns []schemaPattern
	for _, raw := range given {
		parts, ok := nameParts(raw)
		if !ok || len(parts) != 2 {
			return nil, fmt.Errorf("invalid %s: %q (expected <database>.<schema>)", flagName, raw)
		}
		patterns = append(patterns, schemaPattern{parts[0], parts[1]})
	}
	return patterns, nil
}

// nameParts splits a dotted name, a part of which may be in quotes or
// brackets.
func nameParts(raw string) ([]namePattern, bool) {
	var parts []namePattern
	for rest := strings.TrimSpace(raw); ; {
		var part namePattern
		if closing := map[byte]string{'"': `"`, '[': "]"}[(rest + " ")[0]]; closing != "" {
			text, after, closed := strings.Cut(rest[1:], closing)
			// The quote in a quoted name is written twice.
			for closed && strings.HasPrefix(after, closing) {
				var more string
				more, after, closed = strings.Cut(after[1:], closing)
				text += closing + more
			}
			if !closed {
				return nil, false
			}
			part, rest = namePattern{text, true}, after
		} else {
			end := strings.IndexByte(rest, '.')
			if end < 0 {
				end = len(rest)
			}
			part, rest = namePattern{rest[:end], false}, rest[end:]
		}
		if part.text == "" {
			return nil, false
		}
		parts = append(parts, part)
		if rest == "" {
			return parts, true
		}
		if rest[0] != '.' {
			return nil, false
		}
		rest = rest[1:]
	}
}

// previousDefinitions are those of the snapshot a pull updates.
type previousDefinitions struct {
	// before is the time a change is known to be in the snapshot from.
	before      time.Time
	definitions map[string]Definition
	archive     *zip.ReadCloser
	texts       map[string]*zip.File
}

func definitionKey(d Definition) string {
	parts := []string{d.Kind, "", "", d.Name.Name.Name, d.Signature}
	if d.Name.Database != nil {
		parts[1] = d.Name.Database.Name
	}
	if d.Name.Schema != nil {
		parts[2] = d.Name.Schema.Name
	}
	return strings.Join(parts, "\x00")
}

func readPrevious(path string, overlap time.Duration) (*previousDefinitions, error) {
	written, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snapshot struct {
		ListedAt    string       `json:"listed_at"`
		Definitions []Definition `json:"definitions"`
	}
	if err := json.Unmarshal(written, &snapshot); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	previous := &previousDefinitions{definitions: map[string]Definition{}, texts: map[string]*zip.File{}}
	listedAt, err := time.Parse(time.RFC3339, snapshot.ListedAt)
	if err != nil {
		// Without the time nothing is known to be unchanged.
		return previous, nil
	}
	previous.before = listedAt.Add(-overlap)
	for _, definition := range snapshot.Definitions {
		previous.definitions[definitionKey(definition)] = definition
	}
	archive, err := zip.OpenReader(path + ".defs")
	if errors.Is(err, os.ErrNotExist) {
		return previous, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s.defs: %w", path, err)
	}
	previous.archive = archive
	for _, entry := range archive.File {
		previous.texts[entry.Name] = entry
	}
	return previous, nil
}

// unchanged gives now's definition in the earlier snapshot, and its text,
// where the platform's time says it is the same.
func (p *previousDefinitions) unchanged(now Definition) (Definition, string, bool) {
	if p == nil {
		return Definition{}, "", false
	}
	was, had := p.definitions[definitionKey(now)]
	altered, err := time.Parse(time.RFC3339, now.LastAltered)
	if !had || err != nil || was.LastAltered != now.LastAltered || !altered.Before(p.before) || was.Text == nil {
		return Definition{}, "", false
	}
	if was.Text.Text != nil {
		return was, *was.Text.Text, true
	}
	entry := p.texts[was.Text.SHA256]
	if entry == nil || was.Text.Size == nil {
		return Definition{}, "", false
	}
	file, err := entry.Open()
	if err != nil {
		return Definition{}, "", false
	}
	defer file.Close()
	text, err := io.ReadAll(io.LimitReader(file, int64(*was.Text.Size)+1))
	sum := sha256.Sum256(text)
	if err != nil || hex.EncodeToString(sum[:]) != was.Text.SHA256 {
		return Definition{}, "", false
	}
	return was, string(text), true
}

func (p *previousDefinitions) close() {
	if p != nil && p.archive != nil {
		p.archive.Close()
		p.archive = nil
	}
}

// definitionsFound is what a pull has read of the definitions.
type definitionsFound struct {
	choice   definitionChoice
	schemas  schemaFilter
	texts    *textStore
	previous *previousDefinitions
	found    []Definition
	unread   []UnreadDefinitions
}

// newDefinitions starts those of the snapshot at out.
func newDefinitions(out string, options definitionOptions) (*definitionsFound, error) {
	d := &definitionsFound{choice: options.choice, schemas: options.schemas}
	var err error
	if options.update != "" {
		if d.previous, err = readPrevious(options.update, options.overlap); err != nil {
			return nil, fmt.Errorf("cannot update: %w", err)
		}
	}
	if d.texts, err = newTextStore(out); err != nil {
		d.previous.close()
		return nil, err
	}
	return d, nil
}

// finish puts the definitions in order and their texts in place.
func (d *definitionsFound) finish() error {
	sortDefinitions(d.found)
	// It may be the file the texts go to.
	d.previous.close()
	return d.texts.finish()
}

// abandon removes what a pull that failed had written.
func (d *definitionsFound) abandon() {
	d.previous.close()
	d.texts.abandon()
}

// text keeps the text of an object of kind; one the platform gives none of is
// missing for the reason why.
func (d *definitionsFound) text(kind, is, text, why string) (*DefinitionText, error) {
	switch {
	case !d.choice.wants(kind):
		return missing(is, whyNotPulled), nil
	case text == "":
		return missing(is, why), nil
	default:
		return d.texts.put(is, text)
	}
}

// definitionKinds are the kinds `--definitions` takes.
var definitionKinds = []string{
	"view", "materialized_view", "dynamic_table", "streaming_table", "procedure", "function",
	"trigger", "task", "alert", "stream", "pipe", "event", "external_table", "synonym",
	"agent_job", "stage", "sequence",
}

// definitionChoice is what `--definitions` asks for.
type definitionChoice struct {
	none  bool
	kinds map[string]bool // nil: every kind
}

func parseDefinitionChoice(given string) (definitionChoice, error) {
	switch strings.ToLower(strings.TrimSpace(given)) {
	case "", "all":
		return definitionChoice{}, nil
	case "none":
		return definitionChoice{none: true}, nil
	}
	known := map[string]bool{}
	for _, kind := range definitionKinds {
		known[kind] = true
	}
	kinds := map[string]bool{}
	for _, part := range strings.Split(given, ",") {
		kind := strings.ToLower(strings.TrimSpace(part))
		if !known[kind] {
			return definitionChoice{}, fmt.Errorf(
				"invalid --definitions: %q (expected all, none, or some of: %s)",
				part, strings.Join(definitionKinds, ", "))
		}
		kinds[kind] = true
	}
	return definitionChoice{kinds: kinds}, nil
}

func (c definitionChoice) wants(kind string) bool {
	return !c.none && (c.kinds == nil || c.kinds[kind])
}

// textStore keeps each distinct text once, in a zip archive beside the
// snapshot. One made for a snapshot that goes to standard output keeps none:
// the texts stand in the snapshot.
type textStore struct {
	path    string
	file    *os.File
	archive *zip.Writer
	kept    map[string]bool
}

// newTextStore starts the archive beside the snapshot at out.
func newTextStore(out string) (*textStore, error) {
	if out == "-" {
		return &textStore{}, nil
	}
	path := out + ".defs"
	// Its texts may hold what only their readers should see.
	file, err := os.OpenFile(path+".new", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &textStore{path: path, file: file, archive: zip.NewWriter(file), kept: map[string]bool{}}, nil
}

// put keeps text and says where it is.
func (s *textStore) put(is, text string) (*DefinitionText, error) {
	if s.archive == nil {
		return &DefinitionText{Is: is, Text: &text}, nil
	}
	sum := sha256.Sum256([]byte(text))
	name := hex.EncodeToString(sum[:])
	size := len(text)
	if !s.kept[name] {
		entry, err := s.archive.CreateHeader(&zip.FileHeader{
			Name:     name,
			Method:   zip.Deflate,
			Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC),
		})
		if err != nil {
			return nil, err
		}
		if _, err := entry.Write([]byte(text)); err != nil {
			return nil, err
		}
		s.kept[name] = true
	}
	return &DefinitionText{Is: is, SHA256: name, Size: &size}, nil
}

// finish puts the archive in its place, or removes it where it holds no
// text, along with one an earlier pull left.
func (s *textStore) finish() error {
	if s.archive == nil {
		return nil
	}
	err := errors.Join(s.archive.Close(), s.file.Close())
	s.archive = nil
	if err != nil {
		return err
	}
	if len(s.kept) == 0 {
		if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return os.Remove(s.path + ".new")
	}
	return os.Rename(s.path+".new", s.path)
}

// abandon removes what a pull that failed had written.
func (s *textStore) abandon() {
	if s.archive != nil {
		s.archive.Close()
		s.file.Close()
		os.Remove(s.path + ".new")
		s.archive = nil
	}
}

// sortDefinitions puts them in the order of their names, so that two pulls of
// one database are alike.
func sortDefinitions(definitions []Definition) {
	key := func(d Definition) [5]string {
		part := func(ident *CatalogIdent) string {
			if ident == nil {
				return ""
			}
			return ident.Name
		}
		return [5]string{part(d.Name.Database), part(d.Name.Schema), d.Kind, d.Name.Name.Name, d.Signature}
	}
	sort.SliceStable(definitions, func(i, j int) bool {
		a, b := key(definitions[i]), key(definitions[j])
		for at := range a {
			if a[at] != b[at] {
				return a[at] < b[at]
			}
		}
		return false
	})
}
