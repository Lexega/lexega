// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

// Command lexega-mssql-catalog is the SQL Server catalog sidecar for Lexega.
//
// It connects to a Microsoft SQL Server (or Azure SQL) instance, walks the
// accessible databases via the sys.* catalog views, and emits
// a schema_version=2 CatalogSnapshot JSON consumed by the Rust engine
// (provider "mssql" -> MsSqlCatalogProvider).
//
// Invocation contract (driven by `lexega catalog pull`):
//
//	lexega-mssql-catalog pull --out <file.json|-> [--provider mssql] [conn flags]
//
// Snapshot JSON on stdout (with --out -) or written to the --out path; all
// progress/diagnostics go to stderr so stdout stays clean for piping.
//
// The sidecar is a *recognition* front-end: it reports neutral primitives
// (names, types, nullability, constraint shapes, raw privilege strings). It
// makes no risk/governance verdict — that lives in the Rust/YAML rule layer.
package main

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	_ "github.com/microsoft/go-mssqldb"
	_ "github.com/microsoft/go-mssqldb/integratedauth/krb5"
)

var version = "dev"

// thirdPartyLicenses is what the licenses subcommand prints.
//
//go:embed THIRD_PARTY_LICENSES.txt
var thirdPartyLicenses string

// ---------------------------------------------------------------------------
// Wire structs — the shapes `lexega-sf-catalog` emits, so the Rust serde layer
// (CatalogSnapshot::load_from_path) accepts the output unchanged. Only the
// fields the MSSQL provider populates are kept; omitted fields are
// `#[serde(default)]` on the Rust side. MSSQL has no masking/row-access
// policies (MsSqlCatalogProvider::supports_policies == false), so the policy
// fields are intentionally absent.
// ---------------------------------------------------------------------------

// systemDatabases are skipped unless --include-system-db is passed.
var systemDatabases = map[string]bool{
	"master": true,
	"model":  true,
	"msdb":   true,
	"tempdb": true,
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

type pullArgs struct {
	Out string
	// Provider is forwarded by the Rust CLI; accepted for compatibility and
	// echoed into the snapshot. Always normalized to "mssql".
	Provider string

	connection
	windowsAccount
	IncludeSystemDB bool

	IncludeDB []string
	ExcludeDB []string
	MaxTables int

	IncludeGrants bool
	MaxGrants     int

	Definitions definitionOptions
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "pull":
		args, err := parsePullArgs(os.Args[2:])
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(2)
		}
		if err := runPull(args); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
	case "version", "--version", "-V":
		fmt.Printf("lexega-mssql-catalog %s\n", version)
	case "licenses", "--licenses":
		fmt.Print(thirdPartyLicenses)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	prog := filepath.Base(os.Args[0])
	fmt.Fprintf(os.Stderr, "Usage:\n")
	fmt.Fprintf(os.Stderr, "  %s pull --out <file.json|-> [connection flags]\n", prog)
	fmt.Fprintf(os.Stderr, "  %s licenses\n\n", prog)
	fmt.Fprintf(os.Stderr, "Connection flags (password via env by default):\n")
	fmt.Fprintf(os.Stderr, "  --server <host>            SQL Server host (required unless --connection-string-env)\n")
	fmt.Fprintf(os.Stderr, "  --port <n>                 Port (default: 1433)\n")
	fmt.Fprintf(os.Stderr, "  --auth sql|kerberos        How to sign in (default: sql, a SQL Server login)\n")
	fmt.Fprintf(os.Stderr, "  --user <name>              SQL Server login. With --auth kerberos, a Windows account with its domain,\n")
	fmt.Fprintf(os.Stderr, "                             such as reader@CORP.EXAMPLE.COM; without it, the account you ran kinit for\n")
	fmt.Fprintf(os.Stderr, "  --password-env <ENV>       Env var holding password (default: MSSQL_PASSWORD)\n")
	fmt.Fprintf(os.Stderr, "  --keytab <file>            Sign in with this keytab file, not a password (--auth kerberos only)\n")
	fmt.Fprintf(os.Stderr, "  --kdc <host>               Domain controller (--auth kerberos only; default: ask DNS)\n")
	fmt.Fprintf(os.Stderr, "  --spn <name>               Name the domain knows SQL Server by (--auth kerberos only;\n")
	fmt.Fprintf(os.Stderr, "                             default: MSSQLSvc/<server>:<port>)\n")
	fmt.Fprintf(os.Stderr, "  --database <name>          Initial database to connect to (optional)\n")
	fmt.Fprintf(os.Stderr, "  --encrypt true|false|disable  TLS mode (default: true)\n")
	fmt.Fprintf(os.Stderr, "  --trust-server-cert        Skip server certificate validation\n")
	fmt.Fprintf(os.Stderr, "  --connection-string-env <ENV>  Env var with a full sqlserver:// DSN (overrides the above)\n\n")
	fmt.Fprintf(os.Stderr, "Scope flags:\n")
	fmt.Fprintf(os.Stderr, "  --include-db <DB>          Repeatable; default: all accessible non-system DBs\n")
	fmt.Fprintf(os.Stderr, "  --exclude-db <DB>          Repeatable\n")
	fmt.Fprintf(os.Stderr, "  --include-system-db        Include master/model/msdb/tempdb\n")
	fmt.Fprintf(os.Stderr, "  --max-tables <n>           Cap total tables (default: 0 = unlimited)\n\n")
	fmt.Fprint(os.Stderr, definitionUsage("views, routines, triggers and Agent jobs",
		"keep the texts of that snapshot whose objects have not changed"))
	fmt.Fprintf(os.Stderr, "Grant graph flags:\n")
	fmt.Fprintf(os.Stderr, "  --include-grants           Pull object privileges + role membership\n")
	fmt.Fprintf(os.Stderr, "  --max-grants <n>           Cap object privileges (default: 500000)\n")
}

func parsePullArgs(argv []string) (pullArgs, error) {
	fs := flag.NewFlagSet("pull", flag.ContinueOnError)
	fs.SetOutput(ioDiscard{})

	var a pullArgs
	fs.StringVar(&a.Out, "out", "", "")
	fs.StringVar(&a.Provider, "provider", "mssql", "")
	a.connection.flags(fs, 1433, "MSSQL_PASSWORD")
	a.windowsAccount.flags(fs)
	fs.BoolVar(&a.IncludeSystemDB, "include-system-db", false, "")
	fs.IntVar(&a.MaxTables, "max-tables", 0, "")
	fs.BoolVar(&a.IncludeGrants, "include-grants", false, "")
	fs.IntVar(&a.MaxGrants, "max-grants", 500000, "")
	definitions := definitionFlags(fs)

	var includeDB multiString
	var excludeDB multiString
	fs.Var(&includeDB, "include-db", "")
	fs.Var(&excludeDB, "exclude-db", "")

	if err := fs.Parse(argv); err != nil {
		return pullArgs{}, err
	}
	a.IncludeDB = includeDB
	a.ExcludeDB = excludeDB

	if a.Out == "" {
		return pullArgs{}, errors.New("--out is required")
	}

	// Provider is informational; normalize the accepted aliases to "mssql".
	switch strings.ToLower(strings.TrimSpace(a.Provider)) {
	case "", "mssql", "sqlserver", "sql_server":
		a.Provider = "mssql"
	default:
		return pullArgs{}, fmt.Errorf("invalid --provider: %q (expected mssql)", a.Provider)
	}

	options, err := definitions()
	if err != nil {
		return pullArgs{}, err
	}
	a.Definitions = options

	if err := a.connection.check(); err != nil {
		return a, err
	}
	return a, a.windowsAccount.check(a.connection)
}

const (
	authSQL      = "sql"
	authKerberos = "kerberos"
)

// windowsAccount is how a Windows account signs in, through its domain's
// Kerberos: with its password, a keytab file, or the ticket kinit got.
type windowsAccount struct {
	Auth   string
	Keytab string
	KDC    string
	SPN    string
}

func (w *windowsAccount) flags(fs *flag.FlagSet) {
	fs.StringVar(&w.Auth, "auth", authSQL, "")
	fs.StringVar(&w.Keytab, "keytab", "", "")
	fs.StringVar(&w.KDC, "kdc", "", "")
	fs.StringVar(&w.SPN, "spn", "", "")
}

func (w windowsAccount) check(c connection) error {
	switch w.Auth {
	case authSQL:
		if w.Keytab != "" || w.KDC != "" || w.SPN != "" {
			return errors.New("--keytab, --kdc and --spn need --auth kerberos")
		}
		return nil
	case authKerberos:
	default:
		return fmt.Errorf("invalid --auth: %q (expected sql or kerberos)", w.Auth)
	}
	if c.ConnectionStringEnv != "" {
		return errors.New("--auth kerberos and --connection-string-env can't be used together")
	}
	if c.User == "" {
		if w.Keytab != "" || w.KDC != "" {
			return errors.New("--keytab and --kdc need --user")
		}
		return nil
	}
	if name, realm := accountOf(c.User); name == "" || realm == "" {
		return errors.New("with --auth kerberos, --user is the account with its domain, such as reader@CORP.EXAMPLE.COM")
	}
	// It is written to a file of settings, where a line break starts another.
	if strings.ContainsAny(w.KDC+c.User, " \t\r\n{}[]") {
		return errors.New("--user and --kdc can't have spaces or brackets in them")
	}
	return nil
}

// accountOf splits an account into its name and its domain's realm, which a
// domain writes in capitals.
func accountOf(user string) (name, realm string) {
	name, realm, _ = strings.Cut(user, "@")
	return name, strings.ToUpper(realm)
}

// ticketFile is the file kinit left its ticket in.
func ticketFile() (string, error) {
	path := os.Getenv("KRB5CCNAME")
	if kind, file, named := strings.Cut(path, ":"); named && len(kind) > 1 {
		if kind != "FILE" {
			return "", fmt.Errorf("can't read a Kerberos ticket from %s: set KRB5CCNAME to a file, such as FILE:/tmp/ticket, and run kinit again", path)
		}
		path = file
	}
	if path == "" {
		path = fmt.Sprintf("/tmp/krb5cc_%d", os.Getuid())
	}
	if _, err := os.Stat(path); err != nil {
		return "", errors.New("there is no Kerberos ticket: run kinit first, or give --user")
	}
	return path, nil
}

// settings is the file the driver reads the domain's Kerberos settings from,
// "" for this machine's own, and what to call once it is read. One is written
// where the machine has none, or --kdc says what they would.
func (w windowsAccount) settings(user string) (string, func(), error) {
	keep := func() {}
	_, err := os.Stat("/etc/krb5.conf")
	if own := err == nil || os.Getenv("KRB5_CONFIG") != ""; own && w.KDC == "" {
		return "", keep, nil
	}
	_, realm := accountOf(user)
	text := fmt.Sprintf("[libdefaults]\n  default_realm = %s\n  dns_lookup_kdc = %t\n", realm, w.KDC == "")
	if w.KDC != "" {
		text += fmt.Sprintf("[realms]\n  %s = {\n    kdc = %s\n  }\n", realm, w.KDC)
	}
	file, err := os.CreateTemp("", "lexega-krb5-*.conf")
	if err != nil {
		return "", keep, err
	}
	remove := func() { os.Remove(file.Name()) }
	_, err = file.WriteString(text)
	return file.Name(), remove, errors.Join(err, file.Close())
}

// refusals are what a domain says of a sign-in it refuses, in plain words.
var refusals = []struct{ said, means string }{
	{"KDC_ERR_PREAUTH_FAILED", "the domain refused the password or the keytab"},
	{"KDC_ERR_C_PRINCIPAL_UNKNOWN", "the domain has no account by this name"},
	{"KDC_ERR_S_PRINCIPAL_UNKNOWN", "the domain doesn't know SQL Server by this name: give its full name, or its service name (SPN)"},
	{"KDC_ERR_CLIENT_REVOKED", "the account is disabled or locked"},
	{"KDC_ERR_KEY_EXPIRED", "the account's password has expired"},
	{"failed sending AS_REQ to KDC", "no domain controller answers: check the account's domain, or give the domain controller's address"},
	{"KRB_AP_ERR_SKEW", "the clock of this machine and the domain's are more than 5 minutes apart"},
}

// explained puts what err means before it, where that is known.
func (w windowsAccount) explained(err error) error {
	for _, refusal := range refusals {
		if w.Auth == authKerberos && strings.Contains(err.Error(), refusal.said) {
			return fmt.Errorf("%s: %w", refusal.means, err)
		}
	}
	return err
}

// buildDSN constructs a sqlserver:// connection URL from the parsed args.
// When --connection-string-env is set, that env var supplies the full DSN
// verbatim. settings is the file of Kerberos settings, "" for the machine's.
func buildDSN(a pullArgs, settings string) (string, error) {
	if a.ConnectionStringEnv != "" {
		return a.connectionString()
	}

	password := os.Getenv(a.PasswordEnv)

	u := &url.URL{Scheme: "sqlserver"}
	if a.User != "" {
		u.User = url.UserPassword(a.User, password)
	}
	host := a.Server
	if a.Port > 0 {
		host = fmt.Sprintf("%s:%d", a.Server, a.Port)
	}
	u.Host = host

	q := url.Values{}
	if a.Database != "" {
		q.Set("database", a.Database)
	}
	q.Set("encrypt", strings.ToLower(strings.TrimSpace(a.Encrypt)))
	if a.TrustServerCert {
		q.Set("TrustServerCertificate", "true")
	}
	q.Set("app name", "lexega-mssql-catalog")
	if a.Auth == authKerberos {
		q.Set("authenticator", "krb5")
		if a.User == "" {
			ticket, err := ticketFile()
			if err != nil {
				return "", err
			}
			q.Set("krb5-credcachefile", ticket)
		} else {
			name, realm := accountOf(a.User)
			if a.Keytab == "" && password == "" {
				return "", fmt.Errorf("put the account's password in %s, or give --keytab", a.PasswordEnv)
			}
			u.User = url.UserPassword(name, password)
			q.Set("krb5-realm", realm)
		}
		if a.Keytab != "" {
			u.User = url.User(u.User.Username())
			q.Set("krb5-keytabfile", a.Keytab)
		}
		if settings != "" {
			q.Set("krb5-configfile", settings)
		}
		if a.SPN != "" {
			q.Set("ServerSPN", a.SPN)
		}
	}
	u.RawQuery = q.Encode()

	return u.String(), nil
}

func runPull(args pullArgs) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	var settings string
	if args.Auth == authKerberos {
		written, remove, err := args.settings(args.User)
		defer remove()
		if err != nil {
			return fmt.Errorf("write the Kerberos settings: %w", err)
		}
		settings = written
	}
	dsn, err := buildDSN(args, settings)
	if err != nil {
		return err
	}

	progressf("Connecting to SQL Server ...")
	db, err := sql.Open("sqlserver", dsn)
	if err != nil {
		return fmt.Errorf("open sqlserver: %w", err)
	}
	defer db.Close()

	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("connect: %w", args.explained(err))
	}
	progressf("Connected.")

	progressf("Discovering databases ...")
	allDBs, err := listDatabases(ctx, db)
	if err != nil {
		return fmt.Errorf("list databases: %w", err)
	}

	var dbNames []string
	for _, candidate := range allDBs {
		if !args.IncludeSystemDB && systemDatabases[strings.ToLower(candidate)] {
			continue
		}
		if len(args.IncludeDB) > 0 && !matchesAnyCI(candidate, args.IncludeDB) {
			continue
		}
		if len(args.ExcludeDB) > 0 && matchesAnyCI(candidate, args.ExcludeDB) {
			continue
		}
		if !args.Definitions.schemas.takesDatabase(candidate) {
			continue
		}
		dbNames = append(dbNames, candidate)
	}
	if len(args.IncludeDB) > 0 && len(dbNames) == 0 {
		return fmt.Errorf("no databases matched --include-db filters: %v", args.IncludeDB)
	}
	sort.Strings(dbNames)
	progressf("Databases selected: %d", len(dbNames))

	snapshot := CatalogSnapshot{SchemaVersion: schemaVersion}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	snapshot.GeneratedAt = &now
	provider := "mssql"
	snapshot.Provider = &provider
	source := fmt.Sprintf("mssql server=%s database=%s user=%s", args.Server, args.Database, args.User)
	snapshot.Source = &source

	found, err := newDefinitions(args.Out, args.Definitions)
	if err != nil {
		return err
	}
	defer found.abandon()
	definitions := definitionPuller{db: db, definitionsFound: found}
	if !definitions.choice.none {
		snapshot.SchemaVersion = schemaVersionWithDefinitions
		rows, err := queryRows(ctx, db, "SELECT CONVERT(varchar(33), SYSUTCDATETIME(), 126) + 'Z' AS listed_at")
		if err != nil {
			return fmt.Errorf("read the server's clock: %w", err)
		}
		snapshot.ListedAt = getField(rows[0], "listed_at")
	}

	tablesSeen := 0
	for _, dbName := range dbNames {
		if args.MaxTables > 0 && tablesSeen >= args.MaxTables {
			progressf("Reached max tables limit (%d); stopping.", args.MaxTables)
			break
		}
		progressf("Pulling %s ...", dbName)
		if !definitions.choice.none {
			before := len(definitions.found)
			if err := definitions.database(ctx, dbName); err != nil {
				return fmt.Errorf("pull the definitions of %s: %w", dbName, err)
			}
			progressf("  %s: definitions=%d", dbName, len(definitions.found)-before)
		}
		dbEntry, count, err := pullDatabase(ctx, db, dbName, args.Definitions.schemas, args.MaxTables, &tablesSeen)
		if err != nil {
			return fmt.Errorf("pull database %s: %w", dbName, err)
		}
		if count == 0 {
			progressf("  %s: no tables (skipped)", dbName)
			continue
		}
		progressf("  %s: tables=%d (total_tables=%d)", dbName, count, tablesSeen)
		snapshot.Databases = append(snapshot.Databases, dbEntry)
	}

	if args.IncludeGrants {
		grants, err := pullGrantGraph(ctx, db, dbNames, args.MaxGrants)
		if err != nil {
			progressf("warning: failed to pull grant graph: %v", err)
		} else {
			snapshot.Grants = grants
			progressf("Grant graph: role_hierarchy=%d object_privileges=%d user_roles=%d",
				len(grants.RoleHierarchy), len(grants.ObjectPrivileges), len(grants.UserRoles))
		}
	}

	sort.Slice(snapshot.Databases, func(i, j int) bool {
		return strings.ToUpper(snapshot.Databases[i].Name.Name) < strings.ToUpper(snapshot.Databases[j].Name.Name)
	})

	if !definitions.choice.none {
		// The jobs of the databases chosen, where some were.
		var chosen []string
		if len(args.IncludeDB) > 0 || len(args.ExcludeDB) > 0 || len(args.Definitions.schemas.include) > 0 {
			chosen = dbNames
		}
		if err := definitions.jobs(ctx, chosen); err != nil {
			return fmt.Errorf("pull the Agent's jobs: %w", err)
		}
	}

	if err := definitions.finish(); err != nil {
		return fmt.Errorf("write the definitions: %w", err)
	}
	snapshot.Definitions, snapshot.DefinitionsUnread = definitions.found, definitions.unread
	if err := args.Definitions.writeRights(func(ctx context.Context, rights *loginRights) error {
		// What it may do elsewhere counts, whatever is pulled.
		return askRights(ctx, definitions, slices.DeleteFunc(allDBs, func(name string) bool {
			return systemDatabases[strings.ToLower(name)]
		}), rights)
	}); err != nil {
		return fmt.Errorf("write what the login may do: %w", err)
	}
	return writeSnapshot(args.Out, snapshot)
}

// ---------------------------------------------------------------------------
// Extraction
// ---------------------------------------------------------------------------

func listDatabases(ctx context.Context, db *sql.DB) ([]string, error) {
	const q = `SELECT name FROM sys.databases
WHERE state_desc = 'ONLINE' AND HAS_DBACCESS(name) = 1
ORDER BY name`
	rows, err := queryRows(ctx, db, q)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		if name := getField(r, "name"); name != "" {
			out = append(out, name)
		}
	}
	return out, nil
}

// pullDatabase extracts one database's schemas/tables/columns/constraints.
// Every catalog query is qualified with the database name (e.g.
// `[db].sys.objects`) so we never need to switch the connected database —
// matching SQL Server's three-part db.schema.object model.
func pullDatabase(ctx context.Context, db *sql.DB, dbName string, schemas schemaFilter, maxTables int, tablesSeen *int) (CatalogDatabase, int, error) {
	dbq := bracketQuote(dbName)

	// 1) Tables + views (sys.objects, object_id-keyed — avoids the
	// INFORMATION_SCHEMA view-resolution + string-join overhead).
	tblRows, err := queryRows(ctx, db, fmt.Sprintf(
		`SELECT s.name AS table_schema, o.name AS table_name, o.type AS object_type
FROM %s.sys.objects o
JOIN %s.sys.schemas s ON o.schema_id = s.schema_id
WHERE o.type IN ('U', 'V')
ORDER BY s.name, o.name`, dbq, dbq))
	if err != nil {
		return CatalogDatabase{}, 0, err
	}
	tblRows = schemas.of(tblRows, dbName, "table_schema")

	set := newTableSet(mssqlIdent)
	for _, r := range tblRows {
		if maxTables > 0 && *tablesSeen >= maxTables {
			progressf("  %s: reached max-tables cap; remaining tables in this database skipped", dbName)
			break
		}
		if set.add(r, mapTableKind(getField(r, "object_type"), false)) {
			*tablesSeen++
		}
	}

	// 2) External tables (best-effort; feature may be unavailable).
	if extRows, err := queryRows(ctx, db, fmt.Sprintf(
		`SELECT s.name AS table_schema, et.name AS table_name
FROM %s.sys.external_tables et
JOIN %s.sys.schemas s ON et.schema_id = s.schema_id`, dbq, dbq)); err == nil {
		for _, r := range extRows {
			if t := set.of(r); t != nil {
				t.Kind = "ExternalTable"
			}
		}
	}

	// 3) Columns (sys.columns + sys.types; user_type_id resolves user-defined
	// types to their base type name, ordered by column_id).
	chosen := schemas.clause("s.name", "N'", tblRows, "table_schema")
	if chosen != "" {
		chosen = " AND " + chosen
	}
	colRows, err := queryRows(ctx, db, fmt.Sprintf(
		`SELECT s.name AS table_schema, o.name AS table_name, c.name AS column_name,
       ty.name AS data_type, CAST(c.is_nullable AS int) AS is_nullable
FROM %s.sys.columns c
JOIN %s.sys.objects o ON c.object_id = o.object_id
JOIN %s.sys.schemas s ON o.schema_id = s.schema_id
JOIN %s.sys.types ty ON c.user_type_id = ty.user_type_id
WHERE o.type IN ('U', 'V')%s
ORDER BY s.name, o.name, c.column_id`, dbq, dbq, dbq, dbq, chosen))
	if err != nil {
		return CatalogDatabase{}, 0, err
	}
	// The rows come in column_id order: the order the table declares.
	set.addColumns(colRows)

	// 4) Primary key / unique constraints.
	if err := attachKeyConstraints(ctx, db, dbq, dbName, set); err != nil {
		return CatalogDatabase{}, 0, err
	}

	// 5) Foreign keys (sys.* catalog views).
	if err := attachForeignKeys(ctx, db, dbq, dbName, set); err != nil {
		return CatalogDatabase{}, 0, err
	}

	// 6) Row/byte estimates (best-effort; catalog metadata, no DMV so the
	// VIEW DATABASE STATE permission is not required). Row counts and byte
	// sizes are computed in SEPARATE queries on purpose: joining
	// sys.partitions to sys.allocation_units fans each partition out into up
	// to three rows, which would multiply SUM(rows).

	// Row counts: sys.partitions.rows for the heap (index_id 0) or clustered
	// index (index_id 1) — a table has exactly one of those, so no double
	// counting across index types; SUM covers multiple physical partitions.
	if rowRows, err := queryRows(ctx, db, fmt.Sprintf(
		`SELECT s.name AS table_schema, t.name AS table_name, SUM(p.rows) AS row_count
FROM %s.sys.tables t
JOIN %s.sys.schemas s ON t.schema_id = s.schema_id
JOIN %s.sys.partitions p ON t.object_id = p.object_id AND p.index_id IN (0, 1)
GROUP BY s.name, t.name`, dbq, dbq, dbq)); err == nil {
		set.addSizes(rowRows)
	}

	// Byte sizes: total allocated pages across all partitions/indexes
	// (8 KB/page). au.type 1/3 (in-row / row-overflow) link via hobt_id;
	// type 2 (LOB) links via partition_id.
	if byteRows, err := queryRows(ctx, db, fmt.Sprintf(
		`SELECT s.name AS table_schema, t.name AS table_name, SUM(a.total_pages) * 8192 AS bytes
FROM %s.sys.tables t
JOIN %s.sys.schemas s ON t.schema_id = s.schema_id
JOIN %s.sys.partitions p ON t.object_id = p.object_id
JOIN %s.sys.allocation_units a ON
     (a.type IN (1, 3) AND a.container_id = p.hobt_id)
  OR (a.type = 2 AND a.container_id = p.partition_id)
GROUP BY s.name, t.name`, dbq, dbq, dbq, dbq)); err == nil {
		set.addSizes(byteRows)
	}

	return CatalogDatabase{Name: mssqlIdent(dbName), Schemas: set.schemas()}, len(set.order), nil
}

func attachKeyConstraints(ctx context.Context, db *sql.DB, dbq, dbName string, set *tableSet) error {
	// sys.key_constraints carries PK/UQ; its unique_index_id points at the
	// backing index whose sys.index_columns give the key columns in order.
	rows, err := queryRows(ctx, db, fmt.Sprintf(
		`SELECT s.name AS table_schema, o.name AS table_name,
       kc.name AS constraint_name,
       CASE kc.type WHEN 'PK' THEN 'PrimaryKey' ELSE 'Unique' END AS constraint_kind,
       col.name AS column_name
FROM %s.sys.key_constraints kc
JOIN %s.sys.objects o ON kc.parent_object_id = o.object_id
JOIN %s.sys.schemas s ON o.schema_id = s.schema_id
JOIN %s.sys.index_columns ic ON kc.parent_object_id = ic.object_id AND kc.unique_index_id = ic.index_id
JOIN %s.sys.columns col ON ic.object_id = col.object_id AND ic.column_id = col.column_id
WHERE kc.type IN ('PK', 'UQ') AND ic.is_included_column = 0
ORDER BY s.name, o.name, kc.name, ic.key_ordinal`,
		dbq, dbq, dbq, dbq, dbq))
	if err != nil {
		return err
	}
	set.addConstraints(rows, dbName)
	return nil
}

func attachForeignKeys(ctx context.Context, db *sql.DB, dbq, dbName string, set *tableSet) error {
	rows, err := queryRows(ctx, db, fmt.Sprintf(
		`SELECT 'ForeignKey' AS constraint_kind, fk.name AS constraint_name,
       s1.name AS table_schema, t1.name AS table_name, c1.name AS column_name,
       s2.name AS ref_schema, t2.name AS ref_table, c2.name AS ref_column,
       1 - CAST(fk.is_disabled AS int) AS enforced,
       1 - CAST(fk.is_not_trusted AS int) AS rely
FROM %s.sys.foreign_keys fk
JOIN %s.sys.foreign_key_columns fkc ON fk.object_id = fkc.constraint_object_id
JOIN %s.sys.tables t1 ON fkc.parent_object_id = t1.object_id
JOIN %s.sys.schemas s1 ON t1.schema_id = s1.schema_id
JOIN %s.sys.columns c1 ON fkc.parent_object_id = c1.object_id AND fkc.parent_column_id = c1.column_id
JOIN %s.sys.tables t2 ON fkc.referenced_object_id = t2.object_id
JOIN %s.sys.schemas s2 ON t2.schema_id = s2.schema_id
JOIN %s.sys.columns c2 ON fkc.referenced_object_id = c2.object_id AND fkc.referenced_column_id = c2.column_id
ORDER BY fk.name, fkc.constraint_column_id`,
		dbq, dbq, dbq, dbq, dbq, dbq, dbq, dbq))
	if err != nil {
		return err
	}

	set.addConstraints(rows, dbName)
	return nil
}

// askRights asks what the login may do on the server and in each of dbNames.
func askRights(ctx context.Context, definitions definitionPuller, dbNames []string, rights *loginRights) error {
	// Each of these can do anything, or can give itself the right to.
	admins, err := queryRows(ctx, definitions.db, `SELECT CASE WHEN IS_SRVROLEMEMBER('sysadmin') = 1 THEN 'sysadmin'
       WHEN HAS_PERMS_BY_NAME(NULL, NULL, 'CONTROL SERVER') = 1 THEN 'CONTROL SERVER'
       WHEN IS_SRVROLEMEMBER('securityadmin') = 1 THEN 'securityadmin' END AS admin`)
	if err != nil {
		return err
	}
	if rights.Admin = getField(admins[0], "admin"); rights.Admin != "" {
		return nil
	}
	for _, dbName := range dbNames {
		tables, err := definitions.inDatabase(ctx, dbName, `SELECT t.table_schema, t.table_name
FROM (SELECT s.name AS table_schema, o.name AS table_name, QUOTENAME(s.name) + '.' + QUOTENAME(o.name) AS at
      FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id
      WHERE o.type IN ('U', 'V') AND o.is_ms_shipped = 0) t
WHERE HAS_PERMS_BY_NAME(t.at, 'OBJECT', 'INSERT') = 1 OR HAS_PERMS_BY_NAME(t.at, 'OBJECT', 'DELETE') = 1
   OR HAS_PERMS_BY_NAME(t.at, 'OBJECT', 'ALTER') = 1
   OR EXISTS (SELECT 1 FROM sys.fn_my_permissions(t.at, 'OBJECT') p WHERE p.permission_name = 'UPDATE')
ORDER BY t.table_schema, t.table_name`)
		if err != nil {
			// What the others say still counts.
			rights.unchecked(fmt.Errorf("%s: %w", dbName, err))
			continue
		}
		for _, row := range tables {
			rights.canChange(dbName + "." + getField(row, "table_schema") + "." + getField(row, "table_name"))
		}
	}
	return nil
}

// pullGrantGraph collects object privileges and role membership across the
// selected databases. Object FQNs are db.schema.object.
func pullGrantGraph(ctx context.Context, db *sql.DB, dbNames []string, maxGrants int) (*CatalogGrants, error) {
	grants := &CatalogGrants{}
	seenRoleEdge := map[CatalogRoleEdge]bool{}
	seenUserRole := map[CatalogUserRole]bool{}

	for _, dbName := range dbNames {
		dbq := bracketQuote(dbName)

		// Object privileges (class = 1), grant/grant-with-grant states.
		privRows, err := queryRows(ctx, db, fmt.Sprintf(
			`SELECT pr.name AS grantee, dp.permission_name, dp.state_desc,
       s.name AS schema_name, o.name AS object_name, o.type_desc AS object_type
FROM %s.sys.database_permissions dp
JOIN %s.sys.database_principals pr ON dp.grantee_principal_id = pr.principal_id
JOIN %s.sys.objects o ON dp.major_id = o.object_id
JOIN %s.sys.schemas s ON o.schema_id = s.schema_id
WHERE dp.class = 1 AND dp.state IN ('G', 'W')`,
			dbq, dbq, dbq, dbq))
		if err != nil {
			progressf("  warning: object privileges for %s: %v", dbName, err)
		} else {
			for _, r := range privRows {
				if maxGrants > 0 && len(grants.ObjectPrivileges) >= maxGrants {
					progressf("  reached max-grants cap (%d); remaining privileges skipped", maxGrants)
					break
				}
				fqn := fmt.Sprintf("%s.%s.%s", dbName, getField(r, "schema_name"), getField(r, "object_name"))
				grants.ObjectPrivileges = append(grants.ObjectPrivileges, CatalogObjectPrivilege{
					Role:       getField(r, "grantee"),
					Privilege:  canonicalizePrivilege(getField(r, "permission_name")),
					ObjectType: mapObjectType(getField(r, "object_type")),
					ObjectFQN:  fqn,
				})
			}
		}

		// Role membership.
		memRows, err := queryRows(ctx, db, fmt.Sprintf(
			`SELECT rp.name AS role_name, mp.name AS member_name, mp.type_desc AS member_type
FROM %s.sys.database_role_members drm
JOIN %s.sys.database_principals rp ON drm.role_principal_id = rp.principal_id
JOIN %s.sys.database_principals mp ON drm.member_principal_id = mp.principal_id`,
			dbq, dbq, dbq))
		if err != nil {
			progressf("  warning: role membership for %s: %v", dbName, err)
			continue
		}
		for _, r := range memRows {
			role := getField(r, "role_name")
			member := getField(r, "member_name")
			if isRolePrincipal(getField(r, "member_type")) {
				edge := CatalogRoleEdge{ParentRole: role, ChildRole: member}
				if !seenRoleEdge[edge] {
					seenRoleEdge[edge] = true
					grants.RoleHierarchy = append(grants.RoleHierarchy, edge)
				}
			} else {
				ur := CatalogUserRole{User: member, Role: role}
				if !seenUserRole[ur] {
					seenUserRole[ur] = true
					grants.UserRoles = append(grants.UserRoles, ur)
				}
			}
		}
	}

	sortGrants(grants)
	return grants, nil
}

// ---------------------------------------------------------------------------
// Helpers (pure — unit-tested in main_test.go)
// ---------------------------------------------------------------------------

// mssqlIdent builds a CatalogIdent for SQL Server. The overwhelmingly common
// server collation is case-insensitive (SQL_Latin1_General_CP1_CI_AS), and the
// Rust MsSqlCatalogProvider folds unquoted identifiers to uppercase. Marking
// names case-insensitive (case_sensitive=false) lets that folding resolve
// `Customers`, `customers`, and `CUSTOMERS` to the same catalog entry.
func mssqlIdent(name string) CatalogIdent {
	return CatalogIdent{Name: name, CaseSensitive: false}
}

// mapTableKind folds a sys.objects.type code ('U' user table, 'V' view) into
// the catalog kind vocabulary. The ANSI 'BASE TABLE'/'VIEW' spellings are also
// accepted so the mapper is robust to either metadata source.
func mapTableKind(objectType string, isExternal bool) string {
	if isExternal {
		return "ExternalTable"
	}
	switch strings.ToUpper(strings.TrimSpace(objectType)) {
	case "U", "BASE TABLE":
		return "Table"
	case "V", "VIEW":
		return "View"
	default:
		return "Unknown"
	}
}

// mapObjectType folds sys.objects.type_desc into the catalog's object-type
// vocabulary (TABLE / VIEW / PROCEDURE / FUNCTION / ...).
func mapObjectType(typeDesc string) string {
	switch strings.ToUpper(strings.TrimSpace(typeDesc)) {
	case "USER_TABLE", "INTERNAL_TABLE", "SYSTEM_TABLE":
		return "TABLE"
	case "VIEW":
		return "VIEW"
	case "SQL_STORED_PROCEDURE", "EXTENDED_STORED_PROCEDURE", "CLR_STORED_PROCEDURE":
		return "PROCEDURE"
	case "SQL_SCALAR_FUNCTION", "SQL_TABLE_VALUED_FUNCTION", "SQL_INLINE_TABLE_VALUED_FUNCTION",
		"CLR_SCALAR_FUNCTION", "CLR_TABLE_VALUED_FUNCTION", "AGGREGATE_FUNCTION":
		return "FUNCTION"
	case "SYNONYM":
		return "SYNONYM"
	case "SEQUENCE_OBJECT":
		return "SEQUENCE"
	default:
		s := strings.ToUpper(strings.TrimSpace(typeDesc))
		if s == "" {
			return "OBJECT"
		}
		return s
	}
}

// canonicalizePrivilege uppercases and trims a SQL Server permission name.
func canonicalizePrivilege(perm string) string {
	return strings.ToUpper(strings.TrimSpace(perm))
}

// isRolePrincipal reports whether a database principal type_desc denotes a role
// (vs a user) for role-hierarchy vs user-role classification.
func isRolePrincipal(typeDesc string) bool {
	switch strings.ToUpper(strings.TrimSpace(typeDesc)) {
	case "DATABASE_ROLE", "APPLICATION_ROLE":
		return true
	default:
		return false
	}
}

// bracketQuote wraps an identifier in [ ] brackets, escaping ] by doubling.
func bracketQuote(name string) string {
	return "[" + strings.ReplaceAll(name, "]", "]]") + "]"
}
