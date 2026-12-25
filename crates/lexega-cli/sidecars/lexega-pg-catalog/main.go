// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

// Command lexega-pg-catalog is the PostgreSQL catalog sidecar for Lexega.
//
// It connects to a PostgreSQL server (11 or later), reads the pg_catalog
// tables of the databases chosen, and emits a CatalogSnapshot JSON consumed by
// the Rust engine (provider "postgresql"): schema_version=3 with the
// definitions of views, routines, triggers and sequences, 2 without.
//
// Invocation contract (driven by `lexega catalog pull`):
//
//	lexega-pg-catalog pull --out <file.json|-> [--provider postgresql] [conn flags]
//
// Snapshot JSON on stdout (with --out -) or written to the --out path; all
// progress/diagnostics go to stderr so stdout stays clean for piping.
//
// It reads names, types and definitions, never a row of a table, in a
// transaction that can write nothing.
package main

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

var version = "dev"

// thirdPartyLicenses is what the licenses subcommand prints.
//
//go:embed THIRD_PARTY_LICENSES.txt
var thirdPartyLicenses string

type pullArgs struct {
	Out string
	connection

	IncludeDB []string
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
		fmt.Printf("lexega-pg-catalog %s\n", version)
	case "licenses", "--licenses":
		fmt.Print(thirdPartyLicenses)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	prog := filepath.Base(os.Args[0])
	fmt.Fprintf(os.Stderr, `Usage:
  %s pull --out <file.json|-> [connection flags]
  %s licenses

Connection flags (password via env by default):
  --server <host>            PostgreSQL host (required unless --connection-string-env)
  --port <n>                 Port (default: 5432)
  --user <name>              User to connect as
  --password-env <ENV>       Env var holding the password (default: PGPASSWORD)
  --database <name>          Database to read (default: the user's name)
  --encrypt true|false|disable  Whether to connect over TLS (default: true)
  --trust-server-cert        Skip server certificate validation
  --connection-string-env <ENV>  Env var with a full postgres:// URL (overrides the above)

Scope flags:
  --include-db <DB>          Read this database instead of --database. Repeatable
  --max-tables <n>           Cap total tables (default: 0 = unlimited)

`, prog, prog)
	fmt.Fprint(os.Stderr, definitionUsage("views, routines and triggers",
		"accepted, but Lexega always reads every definition: PostgreSQL\n                                  doesn't record when one changed"))
	fmt.Fprint(os.Stderr, `Grant graph flags:
  --include-grants           Pull object privileges + role membership
  --max-grants <n>           Cap object privileges (default: 500000)
`)
}

func parsePullArgs(argv []string) (pullArgs, error) {
	fs := flag.NewFlagSet("pull", flag.ContinueOnError)
	fs.SetOutput(ioDiscard{})

	var a pullArgs
	var provider string
	var includeDB multiString
	fs.StringVar(&a.Out, "out", "", "")
	fs.StringVar(&provider, "provider", "postgresql", "")
	a.connection.flags(fs, 5432, "PGPASSWORD")
	fs.Var(&includeDB, "include-db", "")
	fs.IntVar(&a.MaxTables, "max-tables", 0, "")
	fs.BoolVar(&a.IncludeGrants, "include-grants", false, "")
	fs.IntVar(&a.MaxGrants, "max-grants", 500000, "")
	definitions := definitionFlags(fs)
	if err := fs.Parse(argv); err != nil {
		return pullArgs{}, err
	}
	a.IncludeDB = includeDB
	if a.Out == "" {
		return pullArgs{}, errors.New("--out is required")
	}
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "", "postgresql", "postgres", "pg":
	default:
		return pullArgs{}, fmt.Errorf("invalid --provider: %q (expected postgresql)", provider)
	}
	var err error
	if a.Definitions, err = definitions(); err != nil {
		return pullArgs{}, err
	}
	return a, a.connection.check()
}

// buildURL is where to connect: to database, where it names one. A pooler in
// front of the server may keep no prepared statement, so none is made.
func buildURL(a pullArgs, database string) (string, error) {
	var u *url.URL
	if a.ConnectionStringEnv != "" {
		given, err := a.connectionString()
		if err != nil {
			return "", err
		}
		if u, err = url.Parse(given); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
			return "", fmt.Errorf("--connection-string-env %s holds no postgres:// URL", a.ConnectionStringEnv)
		}
	} else {
		u = &url.URL{Scheme: "postgres", Host: net.JoinHostPort(strings.TrimSpace(a.Server), strconv.Itoa(a.Port))}
		if a.User != "" {
			u.User = url.UserPassword(a.User, os.Getenv(a.PasswordEnv))
		}
		u.Path = "/" + a.Database
	}
	if database != "" {
		u.Path = "/" + database
	}
	query := u.Query()
	if a.ConnectionStringEnv == "" {
		query.Set("sslmode", sslMode(a.connection))
	}
	query.Set("default_query_exec_mode", "simple_protocol")
	if query.Get("application_name") == "" {
		query.Set("application_name", "lexega-pg-catalog")
	}
	u.RawQuery = query.Encode()
	return u.String(), nil
}

func sslMode(c connection) string {
	switch {
	case !strings.EqualFold(strings.TrimSpace(c.Encrypt), "true"):
		return "disable"
	case c.TrustServerCert:
		return "require"
	default:
		return "verify-full"
	}
}

func runPull(args pullArgs) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	snapshot := CatalogSnapshot{SchemaVersion: schemaVersion}
	generated := time.Now().UTC().Format(time.RFC3339Nano)
	provider := "postgresql"
	source := fmt.Sprintf("postgresql server=%s database=%s user=%s", args.Server, args.Database, args.User)
	snapshot.GeneratedAt, snapshot.Provider, snapshot.Source = &generated, &provider, &source

	definitions, err := newDefinitions(args.Out, args.Definitions)
	if err != nil {
		return err
	}
	defer definitions.abandon()
	if !definitions.choice.none {
		snapshot.SchemaVersion = schemaVersionWithDefinitions
	}
	grants := &CatalogGrants{}

	databases := args.IncludeDB
	if len(databases) == 0 {
		// The one the connection names.
		databases = []string{""}
	}
	tablesSeen := 0
	for _, database := range databases {
		if args.MaxTables > 0 && tablesSeen >= args.MaxTables {
			progressf("Reached max tables limit (%d); stopping.", args.MaxTables)
			break
		}
		if err := pullOne(ctx, args, database, &snapshot, definitions, grants, &tablesSeen); err != nil {
			return err
		}
	}
	if args.IncludeGrants {
		sortGrants(grants)
		snapshot.Grants = grants
		progressf("Grant graph: role_hierarchy=%d object_privileges=%d user_roles=%d",
			len(grants.RoleHierarchy), len(grants.ObjectPrivileges), len(grants.UserRoles))
	}
	sort.Slice(snapshot.Databases, func(i, j int) bool {
		return snapshot.Databases[i].Name.Name < snapshot.Databases[j].Name.Name
	})
	if err := definitions.finish(); err != nil {
		return fmt.Errorf("write the definitions: %w", err)
	}
	snapshot.Definitions, snapshot.DefinitionsUnread = definitions.found, definitions.unread
	if err := args.Definitions.writeRights(func(ctx context.Context, rights *loginRights) error {
		for _, database := range databases {
			if err := askRights(ctx, args, database, rights); err != nil || rights.Admin != "" {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("write what the login may do: %w", err)
	}
	return writeSnapshot(args.Out, snapshot)
}

// connect opens a connection to database.
func connect(ctx context.Context, args pullArgs, database string) (*sql.DB, *sql.Conn, error) {
	at, err := buildURL(args, database)
	if err != nil {
		return nil, nil, err
	}
	db, err := sql.Open("pgx", at)
	if err != nil {
		return nil, nil, fmt.Errorf("open postgresql: %w", err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		db.Close()
		return nil, nil, fmt.Errorf("connect: %w", err)
	}
	return db, conn, nil
}

// askRights asks what the login may do in database, itself or as any role it
// may take on.
func askRights(ctx context.Context, args pullArgs, database string, rights *loginRights) error {
	db, conn, err := connect(ctx, args, database)
	if err != nil {
		return err
	}
	defer db.Close()
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN TRANSACTION READ ONLY"); err != nil {
		return err
	}
	defer conn.ExecContext(context.Background(), "ROLLBACK")
	// Each of these can make itself a superuser, or is one.
	admins, err := queryRows(ctx, conn, `SELECT CASE WHEN r.rolsuper THEN 'superuser' WHEN r.rolcreaterole THEN 'CREATEROLE' ELSE r.rolname::text END AS admin
FROM pg_catalog.pg_roles r
WHERE pg_catalog.pg_has_role(r.oid, 'MEMBER')
  AND (r.rolsuper OR r.rolcreaterole OR r.rolname IN ('pg_execute_server_program', 'pg_write_server_files'))
ORDER BY r.rolsuper DESC, r.rolcreaterole DESC, r.rolname LIMIT 1`)
	if err != nil {
		return err
	}
	if len(admins) > 0 {
		rights.Admin = getField(admins[0], "admin")
		return nil
	}
	tables, err := queryRows(ctx, conn, `WITH reached AS (SELECT r.oid FROM pg_catalog.pg_roles r WHERE pg_catalog.pg_has_role(r.oid, 'MEMBER'))
SELECT current_database() AS database_name, n.nspname AS table_schema, c.relname AS table_name
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p', 'v', 'f') AND `+ofUsers+` AND EXISTS (SELECT 1 FROM reached r
  WHERE pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE')
    AND (c.relowner = r.oid OR pg_catalog.has_table_privilege(r.oid, c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE')
      OR pg_catalog.has_any_column_privilege(r.oid, c.oid, 'INSERT, UPDATE')))
ORDER BY n.nspname, c.relname`)
	if err != nil {
		return err
	}
	for _, row := range tables {
		rights.canChange(getField(row, "database_name") + "." + getField(row, "table_schema") + "." + getField(row, "table_name"))
	}
	return nil
}

// pullOne reads one database, over a connection of its own.
func pullOne(ctx context.Context, args pullArgs, database string, snapshot *CatalogSnapshot,
	definitions *definitionsFound, grants *CatalogGrants, tablesSeen *int) error {
	progressf("Connecting to PostgreSQL ...")
	db, conn, err := connect(ctx, args, database)
	if err != nil {
		return err
	}
	defer db.Close()
	defer conn.Close()

	rows, err := queryRows(ctx, conn, `SELECT current_database() AS name, current_setting('server_version_num') AS version,
       (SELECT n FROM unnest(current_schemas(false)) WITH ORDINALITY AS s(n, at) ORDER BY at LIMIT 1) AS starts_in,
       to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS listed_at`)
	if err != nil {
		return fmt.Errorf("read the server's version: %w", err)
	}
	dbName, startsIn := getField(rows[0], "name"), getField(rows[0], "starts_in")
	if number, _ := strconv.Atoi(getField(rows[0], "version")); number < 110000 {
		return errors.New("this server is older than PostgreSQL 11, the oldest that can be read")
	}
	if !definitions.choice.none && snapshot.ListedAt == "" {
		snapshot.ListedAt = getField(rows[0], "listed_at")
	}
	// With no schema searched, the server writes every name in a definition
	// with its schema.
	for _, statement := range []string{
		"BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY",
		"SET LOCAL search_path = ''",
	} {
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("start reading: %w", err)
		}
	}
	defer conn.ExecContext(context.Background(), "ROLLBACK")

	progressf("Pulling %s ...", dbName)
	if !definitions.choice.none {
		before := len(definitions.found)
		puller := definitionPuller{conn: conn, database: dbName, startsIn: startsIn, definitionsFound: definitions}
		if err := puller.pull(ctx); err != nil {
			return fmt.Errorf("pull the definitions of %s: %w", dbName, err)
		}
		progressf("  %s: definitions=%d", dbName, len(definitions.found)-before)
	}
	entry, count, err := pullTables(ctx, conn, dbName, args.Definitions.schemas, args.MaxTables, tablesSeen)
	if err != nil {
		return fmt.Errorf("pull database %s: %w", dbName, err)
	}
	progressf("  %s: tables=%d (total_tables=%d)", dbName, count, *tablesSeen)
	if count > 0 {
		snapshot.Databases = append(snapshot.Databases, entry)
	}
	if args.IncludeGrants {
		if err := pullGrants(ctx, conn, dbName, args.MaxGrants, grants); err != nil {
			return fmt.Errorf("pull the grants of %s: %w", dbName, err)
		}
	}
	return nil
}

// ofUsers leaves out the schemas that are the server's own, for the schema
// that n names.
const ofUsers = `n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp|toast_temp)'`

// pullTables reads the tables of the database connected to.
func pullTables(ctx context.Context, conn querier, dbName string, schemas schemaFilter, maxTables int, tablesSeen *int) (CatalogDatabase, int, error) {
	// A partition is a table of its own too. The planner's count is -1 for a
	// table never analyzed.
	rows, err := queryRows(ctx, conn, `SELECT n.nspname AS table_schema, c.relname AS table_name, c.relkind::text AS relkind,
       CASE WHEN c.reltuples >= 0 AND c.relkind IN ('r', 'm') THEN c.reltuples::bigint END AS row_count,
       CASE WHEN c.relkind IN ('r', 'm') THEN c.relpages::bigint * current_setting('block_size')::bigint END AS bytes
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND `+ofUsers+`
ORDER BY n.nspname, c.relname`)
	if err != nil {
		return CatalogDatabase{}, 0, fmt.Errorf("tables: %w", err)
	}
	rows = schemas.of(rows, dbName, "table_schema")
	set := newTableSet(pgIdent)
	for _, row := range rows {
		if maxTables > 0 && *tablesSeen >= maxTables {
			progressf("  %s: reached max-tables cap; remaining tables in this database skipped", dbName)
			break
		}
		if set.add(row, tableKind(getField(row, "relkind"))) {
			*tablesSeen++
		}
	}
	set.addSizes(rows)

	columns, err := queryRows(ctx, conn, `SELECT n.nspname AS table_schema, c.relname AS table_name, a.attname AS column_name,
       pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type, CASE WHEN a.attnotnull THEN 0 ELSE 1 END AS is_nullable
FROM pg_catalog.pg_attribute a
JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND a.attnum > 0 AND NOT a.attisdropped AND `+ofUsers+`
ORDER BY n.nspname, c.relname, a.attnum`)
	if err != nil {
		return CatalogDatabase{}, 0, fmt.Errorf("columns: %w", err)
	}
	set.addColumns(columns)

	constraints, err := queryRows(ctx, conn, `SELECT n.nspname AS table_schema, c.relname AS table_name, k.conname AS constraint_name,
       CASE k.contype WHEN 'p' THEN 'PrimaryKey' WHEN 'u' THEN 'Unique' ELSE 'ForeignKey' END AS constraint_kind,
       a.attname AS column_name, rn.nspname AS ref_schema, rc.relname AS ref_table, ra.attname AS ref_column,
       1 AS enforced, CASE WHEN k.convalidated THEN 1 ELSE 0 END AS rely
FROM pg_catalog.pg_constraint k
JOIN pg_catalog.pg_class c ON c.oid = k.conrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
CROSS JOIN LATERAL unnest(k.conkey) WITH ORDINALITY AS key(attnum, at)
JOIN pg_catalog.pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = key.attnum
LEFT JOIN pg_catalog.pg_class rc ON rc.oid = k.confrelid
LEFT JOIN pg_catalog.pg_namespace rn ON rn.oid = rc.relnamespace
LEFT JOIN pg_catalog.pg_attribute ra ON ra.attrelid = k.confrelid AND ra.attnum = k.confkey[key.at]
WHERE k.contype IN ('p', 'u', 'f') AND `+ofUsers+`
ORDER BY n.nspname, c.relname, k.contype = 'f', k.conname, key.at`)
	if err != nil {
		return CatalogDatabase{}, 0, fmt.Errorf("constraints: %w", err)
	}
	set.addConstraints(constraints, dbName)
	return CatalogDatabase{Name: pgIdent(dbName), Schemas: set.schemas()}, len(set.order), nil
}

// pullGrants adds who may do what in the database connected to, and which
// role is a member of which.
func pullGrants(ctx context.Context, conn querier, dbName string, maxGrants int, grants *CatalogGrants) error {
	const grantee = `CASE g.grantee WHEN 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(g.grantee)::text END`
	privileges, err := queryRows(ctx, conn, `SELECT `+grantee+` AS grantee, g.privilege_type AS privilege, n.nspname AS schema_name, c.relname AS object_name,
       CASE WHEN c.relkind IN ('v', 'm') THEN 'VIEW' WHEN c.relkind = 'S' THEN 'SEQUENCE' ELSE 'TABLE' END AS object_type
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) AS g
WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') AND `+ofUsers+`
UNION ALL
SELECT `+grantee+`, g.privilege_type, n.nspname, p.proname, CASE p.prokind WHEN 'p' THEN 'PROCEDURE' ELSE 'FUNCTION' END
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) AS g
WHERE `+ofUsers)
	if err != nil {
		return err
	}
	for _, row := range privileges {
		if maxGrants > 0 && len(grants.ObjectPrivileges) >= maxGrants {
			progressf("  reached max-grants cap (%d); remaining privileges skipped", maxGrants)
			break
		}
		grants.ObjectPrivileges = append(grants.ObjectPrivileges, CatalogObjectPrivilege{
			Role:       getField(row, "grantee"),
			Privilege:  getField(row, "privilege"),
			ObjectType: getField(row, "object_type"),
			ObjectFQN:  fmt.Sprintf("%s.%s.%s", dbName, getField(row, "schema_name"), getField(row, "object_name")),
		})
	}
	if len(grants.RoleHierarchy)+len(grants.UserRoles) > 0 {
		// Roles are the server's: another database has given them.
		return nil
	}
	members, err := queryRows(ctx, conn, `SELECT DISTINCT r.rolname AS role_name, m.rolname AS member_name,
       CASE WHEN m.rolcanlogin THEN 1 ELSE 0 END AS signs_in
FROM pg_catalog.pg_auth_members a
JOIN pg_catalog.pg_roles r ON r.oid = a.roleid
JOIN pg_catalog.pg_roles m ON m.oid = a.member`)
	if err != nil {
		return err
	}
	for _, row := range members {
		role, member := getField(row, "role_name"), getField(row, "member_name")
		if getField(row, "signs_in") == "1" {
			grants.UserRoles = append(grants.UserRoles, CatalogUserRole{User: member, Role: role})
		} else {
			grants.RoleHierarchy = append(grants.RoleHierarchy, CatalogRoleEdge{ParentRole: role, ChildRole: member})
		}
	}
	return nil
}

// plainName is a name that means the same with quotes and without.
var plainName = regexp.MustCompile(`^[a-z_][a-z0-9_$]*$`)

func pgIdent(name string) CatalogIdent {
	return CatalogIdent{Name: name, CaseSensitive: !plainName.MatchString(name)}
}

// tableKind is the kind of a table by its pg_class.relkind.
func tableKind(relkind string) string {
	switch relkind {
	case "r", "p":
		return "Table"
	case "v":
		return "View"
	case "m":
		return "MaterializedView"
	case "f":
		return "ExternalTable"
	default:
		return "Unknown"
	}
}
