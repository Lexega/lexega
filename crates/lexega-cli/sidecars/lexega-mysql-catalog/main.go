// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

// Command lexega-mysql-catalog is the MySQL catalog sidecar for Lexega.
//
// It connects to a MySQL server (8.0 or later), reads information_schema for
// the databases chosen, and emits a CatalogSnapshot JSON consumed by the Rust
// engine (provider "mysql"): schema_version=3 with the definitions of views,
// routines, triggers and events, 2 without. MySQL names a table by its
// database alone, so each of its databases is a schema of the one that
// information_schema calls "def".
//
// Invocation contract (driven by `lexega catalog pull`):
//
//	lexega-mysql-catalog pull --out <file.json|-> [--provider mysql] [conn flags]
//
// Snapshot JSON on stdout (with --out -) or written to the --out path; all
// progress/diagnostics go to stderr so stdout stays clean for piping.
//
// It reads names, types and definitions, never a row of a table.
package main

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

var version = "dev"

// thirdPartyLicenses is what the licenses subcommand prints.
//
//go:embed THIRD_PARTY_LICENSES.txt
var thirdPartyLicenses string

// everyDatabase is what information_schema calls the database all others are
// schemas of.
const everyDatabase = "def"

type pullArgs struct {
	Out string
	connection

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
		fmt.Printf("lexega-mysql-catalog %s\n", version)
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
  --server <host>            MySQL host (required unless --connection-string-env)
  --port <n>                 Port (default: 3306)
  --user <name>              User to connect as
  --password-env <ENV>       Env var holding the password (default: MYSQL_PWD)
  --encrypt true|false|disable  Whether to connect over TLS (default: true)
  --trust-server-cert        Skip server certificate validation
  --connection-string-env <ENV>  Env var with a full connection string, such as
                             user:password@tcp(host:3306)/ (overrides the above)

Scope flags:
  --include-db <DB>          Repeatable; default: every database the user can see
  --exclude-db <DB>          Repeatable
  --max-tables <n>           Cap total tables (default: 0 = unlimited)

`, prog, prog)
	fmt.Fprint(os.Stderr, definitionUsage("views, routines, triggers and events",
		"keep the texts of that snapshot whose objects have not changed"))
	fmt.Fprint(os.Stderr, `In --include-schema and --exclude-schema, DB is always def: def.shop_* is every
database whose name starts with shop_.

Grant graph flags:
  --include-grants           Pull table and database privileges + role membership
  --max-grants <n>           Cap object privileges (default: 500000)
`)
}

func parsePullArgs(argv []string) (pullArgs, error) {
	fs := flag.NewFlagSet("pull", flag.ContinueOnError)
	fs.SetOutput(ioDiscard{})

	var a pullArgs
	var provider string
	var includeDB, excludeDB multiString
	fs.StringVar(&a.Out, "out", "", "")
	fs.StringVar(&provider, "provider", "mysql", "")
	a.connection.flags(fs, 3306, "MYSQL_PWD")
	fs.Var(&includeDB, "include-db", "")
	fs.Var(&excludeDB, "exclude-db", "")
	fs.IntVar(&a.MaxTables, "max-tables", 0, "")
	fs.BoolVar(&a.IncludeGrants, "include-grants", false, "")
	fs.IntVar(&a.MaxGrants, "max-grants", 500000, "")
	definitions := definitionFlags(fs)
	if err := fs.Parse(argv); err != nil {
		return pullArgs{}, err
	}
	a.IncludeDB, a.ExcludeDB = includeDB, excludeDB
	if a.Out == "" {
		return pullArgs{}, errors.New("--out is required")
	}
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "", "mysql":
	default:
		return pullArgs{}, fmt.Errorf("invalid --provider: %q (expected mysql)", provider)
	}
	var err error
	if a.Definitions, err = definitions(); err != nil {
		return pullArgs{}, err
	}
	return a, a.connection.check()
}

// connectionConfig is how to connect. The session's clock is UTC, it can
// write nothing, and names in a definition are quoted with backticks.
func connectionConfig(a pullArgs) (*mysql.Config, error) {
	config := mysql.NewConfig()
	if a.ConnectionStringEnv != "" {
		given, err := a.connectionString()
		if err != nil {
			return nil, err
		}
		if config, err = mysql.ParseDSN(given); err != nil {
			// The driver's error may quote what it was given.
			return nil, fmt.Errorf("--connection-string-env %s holds no connection string such as user:password@tcp(host:3306)/", a.ConnectionStringEnv)
		}
	} else {
		config.User, config.Passwd = a.User, os.Getenv(a.PasswordEnv)
		config.Net, config.Addr = "tcp", net.JoinHostPort(strings.TrimSpace(a.Server), strconv.Itoa(a.Port))
		config.DBName = a.Database
		switch {
		case !strings.EqualFold(strings.TrimSpace(a.Encrypt), "true"):
			config.TLSConfig = "false"
		case a.TrustServerCert:
			config.TLSConfig = "skip-verify"
		default:
			config.TLSConfig = "true"
		}
	}
	if config.Params == nil {
		config.Params = map[string]string{}
	}
	config.Params["time_zone"] = "'+00:00'"
	config.Params["sql_mode"] = "''"
	config.Params["transaction_read_only"] = "ON"
	return config, nil
}

func runPull(args pullArgs) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	config, err := connectionConfig(args)
	if err != nil {
		return err
	}
	connector, err := mysql.NewConnector(config)
	if err != nil {
		return fmt.Errorf("open mysql: %w", err)
	}
	progressf("Connecting to MySQL ...")
	db := sql.OpenDB(connector)
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer conn.Close()

	rows, err := queryRows(ctx, conn, "SELECT DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS listed_at, VERSION() AS version")
	if err != nil {
		return fmt.Errorf("read the server's version: %w", err)
	}
	if major, _, _ := strings.Cut(getField(rows[0], "version"), "."); len(major) == 1 && major < "8" {
		return errors.New("this server is older than MySQL 8.0, the oldest that can be read")
	}
	names, err := databases(ctx, conn, args)
	if err != nil {
		return err
	}
	progressf("Databases selected: %d", len(names))

	snapshot := CatalogSnapshot{SchemaVersion: schemaVersion}
	generated := time.Now().UTC().Format(time.RFC3339Nano)
	provider := "mysql"
	source := fmt.Sprintf("mysql server=%s user=%s", args.Server, args.User)
	snapshot.GeneratedAt, snapshot.Provider, snapshot.Source = &generated, &provider, &source

	definitions, err := newDefinitions(args.Out, args.Definitions)
	if err != nil {
		return err
	}
	defer definitions.abandon()
	if !definitions.choice.none {
		snapshot.SchemaVersion = schemaVersionWithDefinitions
		snapshot.ListedAt = getField(rows[0], "listed_at")
	}
	if len(names) > 0 {
		if !definitions.choice.none {
			puller := definitionPuller{conn: conn, among: among(names), definitionsFound: definitions}
			if err := puller.pull(ctx); err != nil {
				return fmt.Errorf("pull the definitions: %w", err)
			}
			progressf("  definitions=%d", len(definitions.found))
		}
		entry, count, err := pullTables(ctx, conn, among(names), args.MaxTables)
		if err != nil {
			return fmt.Errorf("pull the tables: %w", err)
		}
		progressf("  tables=%d", count)
		if count > 0 {
			snapshot.Databases = []CatalogDatabase{entry}
		}
		if args.IncludeGrants {
			grants, err := pullGrants(ctx, conn, among(names), args.MaxGrants)
			if err != nil {
				return fmt.Errorf("pull the grants: %w", err)
			}
			snapshot.Grants = grants
			progressf("Grant graph: role_hierarchy=%d object_privileges=%d user_roles=%d",
				len(grants.RoleHierarchy), len(grants.ObjectPrivileges), len(grants.UserRoles))
		}
	}
	if err := definitions.finish(); err != nil {
		return fmt.Errorf("write the definitions: %w", err)
	}
	snapshot.Definitions, snapshot.DefinitionsUnread = definitions.found, definitions.unread
	if err := args.Definitions.writeRights(func(ctx context.Context, rights *loginRights) error {
		return askRights(ctx, conn, rights)
	}); err != nil {
		return fmt.Errorf("write what the login may do: %w", err)
	}
	return writeSnapshot(args.Out, snapshot)
}

// grant is a row of SHOW GRANTS that gives privileges on tables.
type grant struct {
	privileges []string
	// database is a pattern as LIKE reads one, or * for every one.
	database string
	table    string
}

// readGrant reads a row such as
// GRANT SELECT, UPDATE (`email`) ON `shop`.`customers` TO `ana`@`%`; false for
// one that grants a role, a proxy or a routine.
func readGrant(row string) (grant, bool) {
	rest, isGrant := strings.CutPrefix(row, "GRANT ")
	// What is outside of quoted names and of lists of columns.
	var said strings.Builder
	var names []string
	depth, from := 0, -1
	for at := 0; at < len(rest); at++ {
		c := rest[at]
		switch {
		case from >= 0 && c == '`' && at+1 < len(rest) && rest[at+1] == '`':
			at++
		case from >= 0 && c == '`':
			if depth == 0 {
				names = append(names, strings.ReplaceAll(rest[from:at], "``", "`"))
				said.WriteByte('`')
			}
			from = -1
		case from >= 0:
		case c == '`':
			from = at + 1
		case c == '(':
			depth++
		case c == ')':
			depth--
		case depth == 0:
			said.WriteByte(c)
		}
	}
	privileges, on, hasObject := strings.Cut(said.String(), " ON ")
	object, _, _ := strings.Cut(on, " TO ")
	if !isGrant || !hasObject {
		return grant{}, false
	}
	found := grant{database: "*", table: "*"}
	switch object {
	case "*.*":
	case "`.*":
		found.database = names[0]
	case "`.`":
		found.database, found.table = strings.NewReplacer("_", `\_`, "%", `\%`).Replace(names[0]), names[1]
	default:
		return grant{}, false
	}
	for _, privilege := range strings.Split(privileges, ",") {
		found.privileges = append(found.privileges, strings.ToUpper(strings.TrimSpace(privilege)))
	}
	return found, true
}

// like says whether name fits pattern, in which % is any text, _ one letter,
// and \ takes the next one as it is.
func like(pattern, name []rune) bool {
	if len(pattern) == 0 {
		return len(name) == 0
	}
	switch {
	case pattern[0] == '%':
		return like(pattern[1:], name) || len(name) > 0 && like(pattern, name[1:])
	case len(name) == 0:
		return false
	case pattern[0] == '\\' && len(pattern) > 1:
		return pattern[1] == name[0] && like(pattern[2:], name[1:])
	default:
		return (pattern[0] == '_' || pattern[0] == name[0]) && like(pattern[1:], name[1:])
	}
}

func (g grant) covers(database, table string) bool {
	lower := func(text string) []rune { return []rune(strings.ToLower(text)) }
	return (g.database == "*" || like(lower(g.database), lower(database))) && (g.table == "*" || strings.EqualFold(g.table, table))
}

func (g grant) first(among ...string) string {
	for _, privilege := range g.privileges {
		if slices.Contains(among, privilege) {
			return privilege
		}
	}
	return ""
}

// grantsOf are the privileges the session has on tables and databases.
func grantsOf(ctx context.Context, conn querier) ([]grant, error) {
	rows, err := conn.QueryContext(ctx, "SHOW GRANTS")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var grants []grant
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			return nil, err
		}
		if found, ok := readGrant(row); ok {
			grants = append(grants, found)
		}
	}
	return grants, rows.Err()
}

// askRights asks what the user may do, itself or in any role it may take on.
func askRights(ctx context.Context, conn *sql.Conn, rights *loginRights) error {
	if _, err := conn.ExecContext(ctx, "SET ROLE ALL"); err != nil {
		return err
	}
	all, err := grantsOf(ctx, conn)
	if err != nil {
		return err
	}
	var grants []grant
	for _, found := range all {
		change := found.first("ALL PRIVILEGES", "INSERT", "UPDATE", "DELETE", "ALTER", "DROP")
		// Who may change MySQL's own tables, or its users, can take any right.
		if own := found.covers("mysql", "user") && change != ""; own || found.database == "*" {
			admin := found.first("ALL PRIVILEGES", "SUPER", "CREATE USER", "ROLE_ADMIN", "SET_USER_ID", "SET_ANY_DEFINER")
			if admin == "" && own {
				admin = change
			}
			if admin != "" {
				rights.Admin = admin
				return nil
			}
		}
		if change != "" {
			grants = append(grants, found)
		}
	}
	if len(grants) == 0 {
		return nil
	}
	tables, err := queryRows(ctx, conn, `SELECT table_schema AS table_schema, table_name AS table_name FROM information_schema.tables
WHERE table_schema NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys') ORDER BY table_schema, table_name`)
	if err != nil {
		return err
	}
	for _, row := range tables {
		database, table := getField(row, "table_schema"), getField(row, "table_name")
		if slices.ContainsFunc(grants, func(g grant) bool { return g.covers(database, table) }) {
			rights.canChange(database + "." + table)
		}
	}
	return nil
}

// databases are the names of those chosen, of the ones the user can see.
func databases(ctx context.Context, conn querier, args pullArgs) ([]string, error) {
	rows, err := queryRows(ctx, conn, `SELECT schema_name AS name FROM information_schema.schemata
WHERE schema_name NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys') ORDER BY schema_name`)
	if err != nil {
		return nil, fmt.Errorf("list databases: %w", err)
	}
	var names []string
	for _, row := range rows {
		name := getField(row, "name")
		if len(args.IncludeDB) > 0 && !matchesAnyCI(name, args.IncludeDB) || matchesAnyCI(name, args.ExcludeDB) ||
			!args.Definitions.schemas.takes(everyDatabase, name) {
			continue
		}
		names = append(names, name)
	}
	if len(args.IncludeDB) > 0 && len(names) == 0 {
		return nil, fmt.Errorf("the user can see no database named %s", strings.Join(args.IncludeDB, ", "))
	}
	return names, nil
}

// among is a condition's right side: one of names.
func among(names []string) string {
	written := make([]string, len(names))
	for at, name := range names {
		written[at] = "'" + strings.NewReplacer(`\`, `\\`, "'", "''").Replace(name) + "'"
	}
	return "IN (" + strings.Join(written, ", ") + ")"
}

func pullTables(ctx context.Context, conn querier, among string, maxTables int) (CatalogDatabase, int, error) {
	rows, err := queryRows(ctx, conn, `SELECT table_schema AS table_schema, table_name AS table_name, table_type AS table_type,
       table_rows AS row_count, data_length + index_length AS bytes
FROM information_schema.tables WHERE table_schema `+among+` ORDER BY table_schema, table_name`)
	if err != nil {
		return CatalogDatabase{}, 0, fmt.Errorf("tables: %w", err)
	}
	set := newTableSet(mysqlIdent)
	for _, row := range rows {
		if maxTables > 0 && len(set.order) >= maxTables {
			progressf("  reached max-tables cap; remaining tables skipped")
			break
		}
		kind := "Table"
		if getField(row, "table_type") == "VIEW" {
			kind = "View"
		}
		set.add(row, kind)
	}
	set.addSizes(rows)

	columns, err := queryRows(ctx, conn, `SELECT table_schema AS table_schema, table_name AS table_name, column_name AS column_name,
       column_type AS data_type, CASE is_nullable WHEN 'YES' THEN 1 ELSE 0 END AS is_nullable
FROM information_schema.columns WHERE table_schema `+among+` ORDER BY table_schema, table_name, ordinal_position`)
	if err != nil {
		return CatalogDatabase{}, 0, fmt.Errorf("columns: %w", err)
	}
	set.addColumns(columns)

	constraints, err := queryRows(ctx, conn, `SELECT k.table_schema AS table_schema, k.table_name AS table_name, k.constraint_name AS constraint_name,
       CASE t.constraint_type WHEN 'PRIMARY KEY' THEN 'PrimaryKey' WHEN 'UNIQUE' THEN 'Unique' ELSE 'ForeignKey' END AS constraint_kind,
       k.column_name AS column_name, k.referenced_table_schema AS ref_schema, k.referenced_table_name AS ref_table,
       k.referenced_column_name AS ref_column, 1 AS enforced, 1 AS rely
FROM information_schema.key_column_usage k
JOIN information_schema.table_constraints t ON t.constraint_schema = k.constraint_schema
 AND t.constraint_name = k.constraint_name AND t.table_schema = k.table_schema AND t.table_name = k.table_name
WHERE k.table_schema `+among+` AND t.constraint_type IN ('PRIMARY KEY', 'UNIQUE', 'FOREIGN KEY')
ORDER BY k.table_schema, k.table_name, t.constraint_type = 'FOREIGN KEY', k.constraint_name, k.ordinal_position`)
	if err != nil {
		return CatalogDatabase{}, 0, fmt.Errorf("constraints: %w", err)
	}
	set.addConstraints(constraints, everyDatabase)
	return CatalogDatabase{Name: mysqlIdent(everyDatabase), Schemas: set.schemas()}, len(set.order), nil
}

// pullGrants reads who may do what, as far as the user may see it.
func pullGrants(ctx context.Context, conn querier, among string, maxGrants int) (*CatalogGrants, error) {
	grants := &CatalogGrants{}
	privileges, err := queryRows(ctx, conn, `SELECT grantee AS grantee, privilege_type AS privilege, 'TABLE' AS object_type,
       CONCAT('`+everyDatabase+`.', table_schema, '.', table_name) AS object_fqn
FROM information_schema.table_privileges WHERE table_schema `+among+`
UNION ALL
SELECT grantee, privilege_type, 'SCHEMA', CONCAT('`+everyDatabase+`.', table_schema)
FROM information_schema.schema_privileges WHERE table_schema `+among)
	if err != nil {
		return nil, err
	}
	for _, row := range privileges {
		if maxGrants > 0 && len(grants.ObjectPrivileges) >= maxGrants {
			progressf("  reached max-grants cap (%d); remaining privileges skipped", maxGrants)
			break
		}
		grants.ObjectPrivileges = append(grants.ObjectPrivileges, CatalogObjectPrivilege{
			Role:       account(getField(row, "grantee")),
			Privilege:  getField(row, "privilege"),
			ObjectType: getField(row, "object_type"),
			ObjectFQN:  getField(row, "object_fqn"),
		})
	}
	// A role is an account that is locked and has no password.
	members, err := queryRows(ctx, conn, `SELECT CONCAT(e.from_user, '@', e.from_host) AS role_name, CONCAT(e.to_user, '@', e.to_host) AS member_name,
       CASE WHEN u.account_locked = 'Y' AND u.authentication_string = '' THEN 1 ELSE 0 END AS is_role
FROM mysql.role_edges e LEFT JOIN mysql.user u ON u.user = e.to_user AND u.host = e.to_host`)
	if err != nil {
		progressf("  warning: role membership not read: %v", err)
	}
	for _, row := range members {
		role, member := getField(row, "role_name"), getField(row, "member_name")
		if getField(row, "is_role") == "1" {
			grants.RoleHierarchy = append(grants.RoleHierarchy, CatalogRoleEdge{ParentRole: role, ChildRole: member})
		} else {
			grants.UserRoles = append(grants.UserRoles, CatalogUserRole{User: member, Role: role})
		}
	}
	sortGrants(grants)
	return grants, nil
}

// account writes 'ana'@'%' as ana@%.
func account(grantee string) string {
	return strings.ReplaceAll(grantee, "'", "")
}

// mysqlIdent is a name as MySQL gives it: whether letter case counts is the
// server's setting, not the name's.
func mysqlIdent(name string) CatalogIdent {
	return CatalogIdent{Name: name}
}
