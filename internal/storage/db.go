package storage

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/oklog/ulid/v2"
	_ "modernc.org/sqlite" // registers the CGo-free "sqlite" driver
)

// Open opens a *sql.DB for the given driver ("sqlite" | "postgres" | "mysql").
// For SQLite it enables foreign-key enforcement (the modernc driver leaves it
// off by default) and caps the pool at one connection so an in-memory database
// keeps its schema for the lifetime of the handle.
//
// The postgres and mysql drivers must be registered by the importing binary
// (blank import in cmd/); only the SQLite driver is registered here.
func Open(driver, dsn string) (*sql.DB, error) {
	registered := driver
	switch driver {
	case "sqlite":
		registered = "sqlite"
		// Query parameters only attach to the URI form, so normalize the
		// in-memory shorthand before appending the foreign-key pragma.
		if dsn == "" || dsn == ":memory:" {
			dsn = "file::memory:"
		}
		if !strings.Contains(dsn, "_pragma=foreign_keys") {
			sep := "?"
			if strings.Contains(dsn, "?") {
				sep = "&"
			}
			dsn += sep + "_pragma=foreign_keys(1)"
		}
	case "postgres":
		registered = "pgx"
	case "mysql":
		registered = "mysql"
	default:
		return nil, fmt.Errorf("storage: unsupported driver %q", driver)
	}

	db, err := sql.Open(registered, dsn)
	if err != nil {
		return nil, fmt.Errorf("storage: open %s: %w", driver, err)
	}
	if driver == "sqlite" {
		db.SetMaxOpenConns(1)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("storage: ping %s: %w", driver, err)
	}
	return db, nil
}

// RunMigrations applies every "*.up.sql" file in dir, in lexical order, by
// splitting each file into individual statements and executing them. The
// files follow the golang-migrate naming convention so the ops `migrate` CLI
// (see Makefile) can apply the identical files in production.
func RunMigrations(ctx context.Context, db *sql.DB, dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("storage: read migrations dir %q: %w", dir, err)
	}
	var ups []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".up.sql") {
			ups = append(ups, e.Name())
		}
	}
	sort.Strings(ups)
	for _, name := range ups {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("storage: read migration %q: %w", name, err)
		}
		for _, stmt := range splitStatements(string(raw)) {
			if _, err := db.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("storage: apply migration %q: %w", name, err)
			}
		}
	}
	return nil
}

// splitStatements strips line comments and splits a SQL script into individual
// statements on ';'. The migration SQL contains no ';' or '--' inside string
// literals, so this naive split is sufficient and keeps the driver portable
// (postgres/mysql drivers reject multi-statement Exec).
func splitStatements(script string) []string {
	var noComments strings.Builder
	for _, line := range strings.Split(script, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		noComments.WriteString(line)
		noComments.WriteString("\n")
	}
	var out []string
	for _, part := range strings.Split(noComments.String(), ";") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// withTx runs fn inside a transaction, committing on success and rolling back
// on error or panic.
func withTx(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) (err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// newULID returns a fresh ULID string for primary keys.
func newULID() string {
	return ulid.Make().String()
}

// formatTS renders a time as an ISO 8601 UTC string for VARCHAR timestamp
// columns.
func formatTS(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

// parseTS parses an ISO 8601 timestamp string. An empty string yields the zero
// time with no error.
func parseTS(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, s)
}

// nullString wraps a string as a NULL-able value: an empty string becomes NULL.
func nullString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}

// nullTime renders an optional time as a NULL-able ISO 8601 string.
func nullTime(t *time.Time) sql.NullString {
	if t == nil || t.IsZero() {
		return sql.NullString{}
	}
	return sql.NullString{String: formatTS(*t), Valid: true}
}

// timePtr parses a NULL-able timestamp column into an optional time.
func timePtr(ns sql.NullString) (*time.Time, error) {
	if !ns.Valid || ns.String == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, ns.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}
