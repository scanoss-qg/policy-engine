# Storage Model

DB schema (portable SQL) and repository interfaces. All SQL is a subset that
works on SQLite, MySQL 8+, and PostgreSQL 13+. No engine-specific features.

## Forbidden SQL features

This spec MUST NOT use:

- JSONB or any JSON-specific column type. JSON is stored as `TEXT`.
- Triggers, stored procedures, functions.
- Partial indexes (`CREATE INDEX ... WHERE ...`). Constraints that require
  filtering are enforced in code, within transactions.
- `RETURNING` clauses (not portable to MySQL <8.0.21).
- Array column types.
- Native ENUM types. Enums are stored as `VARCHAR` with `CHECK` constraints.
- `SELECT ... FOR UPDATE` for portability (SQLite has limited support).
  Use optimistic locking via the `version` column where needed.

## Tables

### policy_versions

```sql
CREATE TABLE policy_versions (
    policy_id      VARCHAR(64)  NOT NULL,
    version        INTEGER      NOT NULL,
    ir_json        TEXT         NOT NULL,
    ir_hash        CHAR(64)     NOT NULL,
    status         VARCHAR(16)  NOT NULL,
    created_at     VARCHAR(32)  NOT NULL,  -- ISO 8601 UTC string
    created_by     VARCHAR(128) NOT NULL,
    change_note    TEXT,
    PRIMARY KEY (policy_id, version),
    CHECK (status IN ('draft', 'active', 'archived')),
    CHECK (version >= 1)
);

CREATE INDEX idx_policy_versions_status ON policy_versions(status);
CREATE INDEX idx_policy_versions_created_at ON policy_versions(created_at);
```

Notes:
- `created_at` uses VARCHAR for portability. The application formats as
  ISO 8601 UTC (e.g., `2026-05-14T16:42:31.847Z`).
- Status transitions: `draft` -> `active` (on save), `active` -> `archived`
  (on update or explicit archive). No `deleted` state.
- Only one version per `policy_id` may be `active` at any time. This is
  enforced in transaction, not by a partial index.

### violations

```sql
CREATE TABLE violations (
    id                CHAR(26)     PRIMARY KEY,        -- ULID
    policy_id         VARCHAR(64)  NOT NULL,
    policy_version    INTEGER      NOT NULL,
    severity          VARCHAR(8)   NOT NULL,
    component_name    VARCHAR(255) NOT NULL,
    component_version VARCHAR(255) NOT NULL,
    component_purl    VARCHAR(512),
    project_id        VARCHAR(64),
    evidence_json     TEXT         NOT NULL,
    evaluated_at      VARCHAR(32)  NOT NULL,
    input_hash        CHAR(64),
    state             VARCHAR(16)  NOT NULL,
    original_severity VARCHAR(8),
    override_id       CHAR(26),
    override_action   VARCHAR(32),
    CHECK (severity IN ('FAIL', 'WARN', 'INFO')),
    CHECK (state IN ('open', 'suppressed', 'resolved')),
    CHECK (override_action IS NULL OR override_action IN ('change_severity', 'disable')),
    FOREIGN KEY (policy_id, policy_version)
        REFERENCES policy_versions(policy_id, version)
);

CREATE INDEX idx_violations_policy ON violations(policy_id, policy_version);
CREATE INDEX idx_violations_project ON violations(project_id);
CREATE INDEX idx_violations_evaluated_at ON violations(evaluated_at);
CREATE INDEX idx_violations_state ON violations(state);
CREATE INDEX idx_violations_component ON violations(component_name, component_version);
```

### overrides

```sql
CREATE TABLE overrides (
    id                       CHAR(26)     PRIMARY KEY,
    policy_id                VARCHAR(64)  NOT NULL,
    project_id               VARCHAR(64)  NOT NULL,
    action                   VARCHAR(32)  NOT NULL,
    new_severity             VARCHAR(8),
    justification            TEXT         NOT NULL,
    created_by               VARCHAR(128) NOT NULL,
    created_at               VARCHAR(32)  NOT NULL,
    created_against_version  INTEGER      NOT NULL,
    approved_by              VARCHAR(128),
    approved_at              VARCHAR(32),
    state                    VARCHAR(16)  NOT NULL,
    expires_at               VARCHAR(32),
    revoked_by               VARCHAR(128),
    revoked_at               VARCHAR(32),
    revoke_reason            TEXT,
    CHECK (action IN ('change_severity', 'disable')),
    CHECK (state IN ('active', 'expired', 'revoked')),
    CHECK (new_severity IS NULL OR new_severity IN ('FAIL', 'WARN', 'INFO')),
    CHECK (action != 'change_severity' OR new_severity IS NOT NULL),
    CHECK (action != 'disable' OR new_severity IS NULL)
);

CREATE INDEX idx_overrides_policy_project ON overrides(policy_id, project_id);
CREATE INDEX idx_overrides_state ON overrides(state);
CREATE INDEX idx_overrides_expires_at ON overrides(expires_at);
```

### audit_log

```sql
CREATE TABLE audit_log (
    id          CHAR(26)     PRIMARY KEY,
    event_type  VARCHAR(64)  NOT NULL,
    entity_type VARCHAR(32)  NOT NULL,
    entity_id   VARCHAR(128) NOT NULL,
    detail_json TEXT,
    actor       VARCHAR(128) NOT NULL,
    occurred_at VARCHAR(32)  NOT NULL
);

CREATE INDEX idx_audit_entity ON audit_log(entity_type, entity_id);
CREATE INDEX idx_audit_occurred_at ON audit_log(occurred_at);
CREATE INDEX idx_audit_event_type ON audit_log(event_type);
```

### system_state

```sql
CREATE TABLE system_state (
    key   VARCHAR(64) PRIMARY KEY,
    value INTEGER     NOT NULL
);
```

Seed row (inserted by migration 001):

```sql
INSERT INTO system_state (key, value) VALUES ('policy_generation', 0);
```

## Invariants enforced in code

### One active version per policy_id

Cannot be enforced by a portable partial index. The `PolicyRepository.Save`
method MUST run within a transaction:

1. `UPDATE policy_versions SET status = 'archived' WHERE policy_id = ? AND status = 'active'`
2. Compute new version: `SELECT COALESCE(MAX(version), 0) + 1 FROM policy_versions WHERE policy_id = ?`
3. `INSERT INTO policy_versions (..., status='active', version=<new>)`
4. `UPDATE system_state SET value = value + 1 WHERE key = 'policy_generation'`
5. `INSERT INTO audit_log (...)`
6. COMMIT

Optimistic locking: if another transaction inserts the same (policy_id, version),
the unique constraint on (policy_id, version) fires. The repository catches
this and retries.

### One active override per (policy_id, project_id)

Similarly enforced in transaction within `OverrideRepository.Create`:

1. `SELECT COUNT(*) FROM overrides WHERE policy_id = ? AND project_id = ? AND state = 'active'`
2. If count > 0, return error `override_already_exists`.
3. `INSERT INTO overrides (..., state='active')`
4. `INSERT INTO audit_log (...)`
5. COMMIT

### Audit log immutability

Enforced by code convention: the `AuditLogger` interface has no `Update` or
`Delete` methods. SQL-level enforcement would require triggers; we rely on
code review and integration tests instead.

## Repository interfaces

### PolicyRepository

```go
package storage

type PolicyRepository interface {
    // Save inserts a new version of a policy. Increments version, archives
    // the previous active version, and writes audit_log + system_state
    // updates in a single transaction. Idempotent: if the IR hash matches
    // the active version, returns the existing version without inserting.
    Save(ctx context.Context, irJSON []byte, actor, changeNote string) (Policy, error)

    // Get returns a specific version of a policy. Returns ErrNotFound if
    // the version doesn't exist.
    Get(ctx context.Context, policyID string, version int) (Policy, error)

    // GetActive returns the currently active version of a policy.
    GetActive(ctx context.Context, policyID string) (Policy, error)

    // ListActive returns all currently active policies. Used by the
    // evaluator at reload time.
    ListActive(ctx context.Context) ([]Policy, error)

    // ListVersions returns the version history of a single policy,
    // ordered by version descending (most recent first).
    ListVersions(ctx context.Context, policyID string) ([]PolicyVersion, error)

    // Archive transitions the active version to archived. After archiving,
    // there is no active version for this policy_id until a new Save.
    Archive(ctx context.Context, policyID string, actor, reason string) error
}

type Policy struct {
    ID        string
    Version   int
    Status    string  // 'draft', 'active', 'archived'
    IRJSON    []byte
    IRHash    string  // sha256 hex
    CreatedAt time.Time
    CreatedBy string
    ChangeNote string
}

type PolicyVersion struct {
    PolicyID  string
    Version   int
    Status    string
    IRHash    string
    CreatedAt time.Time
    CreatedBy string
    ChangeNote string
}
```

### ViolationRepository

```go
type ViolationRepository interface {
    // SaveBatch persists a batch of violations atomically.
    SaveBatch(ctx context.Context, violations []evaluator.Violation, projectID string) error

    // Get returns a violation by id.
    Get(ctx context.Context, id string) (Violation, error)

    // List returns violations matching the filter, with cursor-based pagination.
    // The returned cursor is opaque; clients pass it back via Filter.Cursor for
    // the next page. Total count is approximate when filters are complex.
    List(ctx context.Context, filter ViolationFilter) ([]Violation, string, int, error)

    // SetState transitions the state of a violation. Writes an audit_log entry
    // in the same transaction.
    SetState(ctx context.Context, id, newState, actor, reason string) error
}

type ViolationFilter struct {
    PolicyID  string
    ProjectID string
    State     string         // "open" | "suppressed" | "resolved" | "" for all
    Severity  string
    Since     *time.Time
    Until     *time.Time
    Limit     int            // default 50, max 500
    Cursor    string         // opaque
}

type Violation struct {
    // Same fields as evaluator.Violation, persisted form
}
```

### OverrideRepository

```go
type OverrideRepository interface {
    Create(ctx context.Context, o Override) (Override, error)
    Get(ctx context.Context, id string) (Override, error)

    // GetActive returns the active override for (policyID, projectID) or
    // nil if none exists. Used by the evaluator.
    GetActive(ctx context.Context, policyID, projectID string) (*Override, error)

    // ListActiveForProject returns all active overrides for a project.
    // Called by the evaluator per Evaluate.
    ListActiveForProject(ctx context.Context, projectID string) ([]Override, error)

    // ListActiveForPolicy returns all active overrides referencing a policy
    // across all projects. Called when a policy is updated to detect
    // affected overrides.
    ListActiveForPolicy(ctx context.Context, policyID string) ([]Override, error)

    // Revoke transitions an override to revoked state.
    Revoke(ctx context.Context, id, actor, reason string) error

    // ExpireDue transitions all overrides with expires_at <= now AND
    // state = 'active' to expired. Returns count expired and writes one
    // audit_log entry per expired override.
    ExpireDue(ctx context.Context, now time.Time) (int, error)
}

type Override struct {
    ID                    string
    PolicyID              string
    ProjectID             string
    Action                string  // 'change_severity' | 'disable'
    NewSeverity           *string
    Justification         string
    CreatedBy             string
    CreatedAt             time.Time
    CreatedAgainstVersion int
    ApprovedBy            string
    ApprovedAt            *time.Time
    State                 string  // 'active' | 'expired' | 'revoked'
    ExpiresAt             *time.Time
    RevokedBy             string
    RevokedAt             *time.Time
    RevokeReason          string
}
```

### AuditLogger

```go
type AuditLogger interface {
    // Log writes an audit event in its own transaction.
    Log(ctx context.Context, event AuditEvent) error

    // LogTx writes within an existing transaction. The caller manages
    // commit/rollback. Used by repositories that need the audit event
    // in the same transaction as the data mutation.
    LogTx(ctx context.Context, tx *sql.Tx, event AuditEvent) error
}

type AuditEvent struct {
    EventType  string       // one of the event types in 12-audit-log.md
    EntityType string       // "policy" | "override" | "violation" | "evaluator" | "evaluation"
    EntityID   string
    Detail     interface{}  // serializable to JSON; schema per event_type
    Actor      string
    OccurredAt time.Time    // if zero, set to now in UTC
}
```

### SystemStateRepository

```go
type SystemStateRepository interface {
    // GetPolicyGeneration returns the current generation counter. Used by
    // the polling loop to detect changes.
    GetPolicyGeneration(ctx context.Context) (int64, error)

    // IncrementPolicyGeneration must be called within an existing transaction
    // by Save/Archive in PolicyRepository.
    IncrementPolicyGenerationTx(ctx context.Context, tx *sql.Tx) error
}
```

## Migrations

Files live under `migrations/`. Naming: `001_init.up.sql`, `001_init.down.sql`,
etc. Uses `golang-migrate/migrate`.

`001_init.up.sql` contains all `CREATE TABLE` statements and the seed row
for `system_state`. `001_init.down.sql` drops all tables in reverse order.

The application runs migrations on startup. Failed migrations abort startup.

## Database driver selection

The repository implementation is shared across drivers. Connection details
are configured via environment variables:

```
DB_DRIVER=sqlite     DB_DSN=./policyc.db
DB_DRIVER=postgres   DB_DSN=postgres://user:pass@host:5432/db?sslmode=disable
DB_DRIVER=mysql      DB_DSN=user:pass@tcp(host:3306)/db?parseTime=true
```

Recommended drivers:
- SQLite: `modernc.org/sqlite` (CGo-free).
- PostgreSQL: `github.com/jackc/pgx/v5/stdlib`.
- MySQL: `github.com/go-sql-driver/mysql`.

For SQLite, the bootstrap MUST execute `PRAGMA foreign_keys = ON` per
connection (the driver does not enable it by default).

## Required tests

- Migrations apply cleanly to fresh SQLite/MySQL/PostgreSQL.
- `PolicyRepository.Save` creates version 1 for a new policy_id.
- `Save` increments version and archives the previous active version.
- `Save` is idempotent: same IR hash returns the existing version, no new row.
- `Save` increments `system_state.policy_generation` in the same transaction.
- Concurrent `Save` on the same policy_id: only one wins (unique constraint).
- `ViolationRepository.SaveBatch` atomically persists multiple violations.
- `ViolationRepository.List` paginates correctly via cursor.
- `OverrideRepository.Create` rejects duplicates for (policy_id, project_id).
- `OverrideRepository.ExpireDue` transitions only overrides past `expires_at`.
- `AuditLogger.Log` and `LogTx` both write valid rows.
- Audit log integration: every state-changing repository operation writes
  the expected event_type.
- Foreign key integrity: cannot insert violation referencing missing version.
