// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

package main

// What the extractors of a database asked in SQL share: the shapes of a
// snapshot, and how rows of names become its tables. Each of them holds this
// file, byte for byte: a test in each compares it with its neighbours'.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

type CatalogIdent struct {
	Name          string `json:"name"`
	CaseSensitive bool   `json:"case_sensitive,omitempty"`
}

type CatalogColumn struct {
	Name     CatalogIdent `json:"name"`
	DataType *string      `json:"data_type,omitempty"`
	Nullable *bool        `json:"nullable,omitempty"`
}

type CatalogTable struct {
	Name    CatalogIdent    `json:"name"`
	Kind    string          `json:"kind,omitempty"`
	Columns []CatalogColumn `json:"columns,omitempty"`
	// ColumnsInOrder says Columns lists the table's columns in the order
	// the table declares them.
	ColumnsInOrder bool `json:"columns_in_order,omitempty"`

	RowCountEstimate *uint64 `json:"row_count_estimate,omitempty"`
	BytesEstimate    *uint64 `json:"bytes_estimate,omitempty"`

	Constraints []CatalogConstraint `json:"constraints,omitempty"`
}

type CatalogObjectName struct {
	Database CatalogIdent `json:"database"`
	Schema   CatalogIdent `json:"schema"`
	Name     CatalogIdent `json:"name"`
}

type CatalogConstraint struct {
	Kind string  `json:"kind,omitempty"`
	Name *string `json:"name,omitempty"`

	Columns []CatalogIdent `json:"columns,omitempty"`

	RefTable   *CatalogObjectName `json:"ref_table,omitempty"`
	RefColumns []CatalogIdent     `json:"ref_columns,omitempty"`

	Enforced *bool `json:"enforced,omitempty"`
	Rely     *bool `json:"rely,omitempty"`
}

type CatalogSchema struct {
	Name   CatalogIdent   `json:"name"`
	Tables []CatalogTable `json:"tables,omitempty"`
}

type CatalogDatabase struct {
	Name    CatalogIdent    `json:"name"`
	Schemas []CatalogSchema `json:"schemas,omitempty"`
}

// CatalogRoleEdge mirrors a role-membership edge. In SQL Server,
// `ALTER ROLE r ADD MEMBER m` makes m inherit r's privileges, so the
// privileges of r (parent/granted) flow to m (child/receiver).
type CatalogRoleEdge struct {
	ParentRole  string `json:"parent"`
	ChildRole   string `json:"child"`
	GrantOption bool   `json:"grant_option,omitempty"`
}

type CatalogObjectPrivilege struct {
	Role       string `json:"role"`
	Privilege  string `json:"privilege"`
	ObjectType string `json:"object_type"`
	ObjectFQN  string `json:"object"`
}

type CatalogUserRole struct {
	User string `json:"user"`
	Role string `json:"role"`
}

type CatalogGrants struct {
	RoleHierarchy    []CatalogRoleEdge        `json:"role_hierarchy,omitempty"`
	ObjectPrivileges []CatalogObjectPrivilege `json:"object_privileges,omitempty"`
	UserRoles        []CatalogUserRole        `json:"user_roles,omitempty"`
}

type CatalogSnapshot struct {
	SchemaVersion uint32            `json:"schema_version"`
	GeneratedAt   *string           `json:"generated_at,omitempty"`
	Source        *string           `json:"source,omitempty"`
	Provider      *string           `json:"provider,omitempty"`
	Databases     []CatalogDatabase `json:"databases,omitempty"`
	Grants        *CatalogGrants    `json:"grants,omitempty"`

	Definitions       []Definition        `json:"definitions,omitempty"`
	DefinitionsUnread []UnreadDefinitions `json:"definitions_unread,omitempty"`
	ListedAt          string              `json:"listed_at,omitempty"`
}

const schemaVersion = 2

// tableKey identifies a table within a single database.
type tableKey struct{ schema, table string }

// marshalSnapshot renders the snapshot as the indented JSON the Rust engine
// loads via CatalogSnapshot::load_from_path.
func marshalSnapshot(snapshot CatalogSnapshot) ([]byte, error) {
	return json.MarshalIndent(snapshot, "", "  ")
}

func progressf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}

type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) { return len(p), nil }

type multiString []string

func (m *multiString) String() string { return strings.Join(*m, ",") }
func (m *multiString) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func writeSnapshot(out string, snapshot CatalogSnapshot) error {
	data, err := marshalSnapshot(snapshot)
	if err != nil {
		return err
	}
	if out == "-" {
		progressf("Writing snapshot to stdout")
		if _, err := os.Stdout.Write(data); err != nil {
			return err
		}
		os.Stdout.Write([]byte("\n"))
		return nil
	}
	progressf("Writing snapshot: %s", out)
	if err := os.WriteFile(out, data, 0o644); err != nil {
		return err
	}
	progressf("Wrote catalog snapshot: %s", out)
	return nil
}

// connection says how to reach a server.
type connection struct {
	Server   string
	Port     int
	User     string
	Database string

	PasswordEnv         string
	ConnectionStringEnv string

	Encrypt         string
	TrustServerCert bool
}

func (c *connection) flags(fs *flag.FlagSet, port int, passwordEnv string) {
	fs.StringVar(&c.Server, "server", "", "")
	fs.IntVar(&c.Port, "port", port, "")
	fs.StringVar(&c.User, "user", "", "")
	fs.StringVar(&c.Database, "database", "", "")
	fs.StringVar(&c.PasswordEnv, "password-env", passwordEnv, "")
	fs.StringVar(&c.ConnectionStringEnv, "connection-string-env", "", "")
	fs.StringVar(&c.Encrypt, "encrypt", "true", "")
	fs.BoolVar(&c.TrustServerCert, "trust-server-cert", false, "")
}

func (c *connection) check() error {
	if c.ConnectionStringEnv == "" && strings.TrimSpace(c.Server) == "" {
		return errors.New("--server is required (or set --connection-string-env)")
	}
	switch strings.ToLower(strings.TrimSpace(c.Encrypt)) {
	case "true", "false", "disable":
		return nil
	default:
		return fmt.Errorf("invalid --encrypt: %q (expected true, false, or disable)", c.Encrypt)
	}
}

// connectionString is what --connection-string-env names.
func (c *connection) connectionString() (string, error) {
	given := strings.TrimSpace(os.Getenv(c.ConnectionStringEnv))
	if given == "" {
		return "", fmt.Errorf("--connection-string-env %s is empty or unset", c.ConnectionStringEnv)
	}
	return given, nil
}

// tableSet is the tables of one database as they are read.
type tableSet struct {
	ident  func(string) CatalogIdent
	tables map[tableKey]*CatalogTable
	order  []tableKey
}

func newTableSet(ident func(string) CatalogIdent) *tableSet {
	return &tableSet{ident: ident, tables: map[tableKey]*CatalogTable{}}
}

// of is the table a row is about, by its table_schema and table_name.
func (s *tableSet) of(row map[string]string) *CatalogTable {
	return s.tables[tableKey{getField(row, "table_schema"), getField(row, "table_name")}]
}

// add adds the table of row, and says whether it is a new one.
func (s *tableSet) add(row map[string]string, kind string) bool {
	key := tableKey{getField(row, "table_schema"), getField(row, "table_name")}
	if key.schema == "" || key.table == "" || s.tables[key] != nil {
		return false
	}
	s.tables[key] = &CatalogTable{Name: s.ident(key.table), Kind: kind}
	s.order = append(s.order, key)
	return true
}

// addColumns adds the columns of rows, which come in the order their tables
// declare them: column_name, data_type, is_nullable.
func (s *tableSet) addColumns(rows []map[string]string) {
	for _, row := range rows {
		table := s.of(row)
		if table == nil {
			continue
		}
		column := CatalogColumn{Name: s.ident(getField(row, "column_name"))}
		if dataType := getField(row, "data_type"); dataType != "" {
			column.DataType = &dataType
		}
		nullable := getField(row, "is_nullable") == "1"
		column.Nullable = &nullable
		table.Columns = append(table.Columns, column)
		table.ColumnsInOrder = true
	}
}

// addConstraints adds the constraints of rows, one for each column of a
// constraint, in its order: constraint_kind, constraint_name, column_name;
// of a foreign key ref_schema, ref_table, ref_column, enforced and rely too.
func (s *tableSet) addConstraints(rows []map[string]string, database string) {
	type constraintKey struct {
		table tableKey
		name  string
	}
	found := map[constraintKey]*CatalogConstraint{}
	var order []constraintKey
	for _, row := range rows {
		name := getField(row, "constraint_name")
		key := constraintKey{tableKey{getField(row, "table_schema"), getField(row, "table_name")}, name}
		constraint := found[key]
		if constraint == nil {
			constraint = &CatalogConstraint{Kind: getField(row, "constraint_kind"), Name: &name}
			if constraint.Kind == "ForeignKey" {
				constraint.RefTable = &CatalogObjectName{
					Database: s.ident(database),
					Schema:   s.ident(getField(row, "ref_schema")),
					Name:     s.ident(getField(row, "ref_table")),
				}
				enforced, rely := getField(row, "enforced") == "1", getField(row, "rely") == "1"
				constraint.Enforced, constraint.Rely = &enforced, &rely
			}
			found[key] = constraint
			order = append(order, key)
		}
		constraint.Columns = append(constraint.Columns, s.ident(getField(row, "column_name")))
		if constraint.Kind == "ForeignKey" {
			constraint.RefColumns = append(constraint.RefColumns, s.ident(getField(row, "ref_column")))
		}
	}
	for _, key := range order {
		if table := s.tables[key.table]; table != nil {
			table.Constraints = append(table.Constraints, *found[key])
		}
	}
}

// addSizes adds what rows estimate: row_count, bytes, or both.
func (s *tableSet) addSizes(rows []map[string]string) {
	for _, row := range rows {
		table := s.of(row)
		if table == nil {
			continue
		}
		if count, ok := parseUint64(getField(row, "row_count")); ok {
			table.RowCountEstimate = &count
		}
		if bytes, ok := parseUint64(getField(row, "bytes")); ok {
			table.BytesEstimate = &bytes
		}
	}
}

// schemas are the tables by schema, both in the order of their names.
func (s *tableSet) schemas() []CatalogSchema {
	tables := map[string][]CatalogTable{}
	for _, key := range s.order {
		tables[key.schema] = append(tables[key.schema], *s.tables[key])
	}
	names := make([]string, 0, len(tables))
	for name := range tables {
		names = append(names, name)
	}
	sort.Strings(names)
	var schemas []CatalogSchema
	for _, name := range names {
		of := tables[name]
		sort.SliceStable(of, func(i, j int) bool {
			return strings.ToUpper(of[i].Name.Name) < strings.ToUpper(of[j].Name.Name)
		})
		schemas = append(schemas, CatalogSchema{Name: s.ident(name), Tables: of})
	}
	return schemas
}

// sortGrants puts what a grant graph holds in the order of its names.
func sortGrants(grants *CatalogGrants) {
	sort.Slice(grants.ObjectPrivileges, func(i, j int) bool {
		a, b := grants.ObjectPrivileges[i], grants.ObjectPrivileges[j]
		if a.ObjectFQN != b.ObjectFQN {
			return a.ObjectFQN < b.ObjectFQN
		}
		if a.Role != b.Role {
			return a.Role < b.Role
		}
		return a.Privilege < b.Privilege
	})
	sort.Slice(grants.RoleHierarchy, func(i, j int) bool {
		a, b := grants.RoleHierarchy[i], grants.RoleHierarchy[j]
		if a.ParentRole != b.ParentRole {
			return a.ParentRole < b.ParentRole
		}
		return a.ChildRole < b.ChildRole
	})
	sort.Slice(grants.UserRoles, func(i, j int) bool {
		a, b := grants.UserRoles[i], grants.UserRoles[j]
		if a.User != b.User {
			return a.User < b.User
		}
		return a.Role < b.Role
	})
}

// matchesAnyCI reports whether candidate equals any filter case-insensitively.
func matchesAnyCI(candidate string, filters []string) bool {
	for _, f := range filters {
		if strings.EqualFold(candidate, f) {
			return true
		}
	}
	return false
}

func parseUint64(s string) (uint64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		// Some drivers render large counts as floats ("1234.0").
		if f, ferr := strconv.ParseFloat(s, 64); ferr == nil && f >= 0 {
			return uint64(f), true
		}
		return 0, false
	}
	return v, true
}

func getField(row map[string]string, name string) string {
	return row[strings.ToLower(name)]
}

// querier is a database, or one connection to it.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func queryRows(ctx context.Context, db querier, q string) ([]map[string]string, error) {
	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}

	out := []map[string]string{}
	for rows.Next() {
		values := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		r := make(map[string]string, len(cols))
		for i, c := range cols {
			key := strings.ToLower(c)
			switch t := values[i].(type) {
			case nil:
				r[key] = ""
			case []byte:
				r[key] = string(t)
			default:
				r[key] = fmt.Sprint(t)
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
