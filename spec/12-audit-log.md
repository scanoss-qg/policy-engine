# Audit Log

The audit log records every state-changing operation in the system. It is
immutable, transactional with the underlying mutation, and limited to a
closed catalog of event types.

## Principles

1. **Immutable**: append-only. No UPDATE, no DELETE, no SQL-level mechanism
   to modify rows. Enforced by interface: `AuditLogger` has only `Log` and
   `LogTx`. Corrections, if ever needed, are made by inserting new events
   that reference the original.

2. **Transactional with operation**: when an audited operation mutates
   state, the audit entry is written in the SAME transaction. If the
   transaction rolls back, no spurious audit entry remains. Async events
   (e.g., `evaluator.reload_failed`) use their own dedicated transaction.

3. **Catalog closed**: only the event types listed below are valid. Adding
   a new type is a contract change.

4. **Schema per event_type**: the `detail_json` field follows a fixed schema
   per event_type, documented below. Consumers can depend on the shape.

## Interface

```go
type AuditLogger interface {
    Log(ctx context.Context, event AuditEvent) error
    LogTx(ctx context.Context, tx *sql.Tx, event AuditEvent) error
}

type AuditEvent struct {
    EventType  string
    EntityType string
    EntityID   string
    Detail     interface{}  // serialized to JSON
    Actor      string
    OccurredAt time.Time    // if zero, set to now() UTC
}
```

`LogTx` is used by repositories that mutate state. `Log` is used by async
operations.

## Event type catalog

The following 14 event types are defined. Adding to this list requires a
spec change.

### Policy events

| event_type | entity_type | When emitted | Source |
|---|---|---|---|
| `policy.created` | `policy` | First version of a policy is saved. | `PolicyRepository.Save` |
| `policy.updated` | `policy` | A new version is saved (version >= 2). | `PolicyRepository.Save` |
| `policy.archived` | `policy` | Active version is archived. | `PolicyRepository.Archive` |
| `policy.compile_failed` | `policy` | A policy fails to compile during reload. | `Evaluator.Reload` |
| `policy.updated_with_active_overrides` | `policy` | An update touches a policy with active overrides. | API handler |

### Override events

| event_type | entity_type | When emitted | Source |
|---|---|---|---|
| `override.created` | `override` | New override is created. | `OverrideRepository.Create` |
| `override.revoked` | `override` | Override is revoked. | `OverrideRepository.Revoke` |
| `override.expired` | `override` | Override transitions to expired by the loop. | `OverrideRepository.ExpireDue` |

### Violation events

| event_type | entity_type | When emitted | Source |
|---|---|---|---|
| `violation.suppressed` | `violation` | Violation state transitions to suppressed. | `ViolationRepository.SetState` |
| `violation.resolved` | `violation` | Violation state transitions to resolved. | `ViolationRepository.SetState` |

Note: `violation.created` is NOT emitted. Violations are records in their own
table; the table itself is the log of violations.

### Evaluator events

| event_type | entity_type | When emitted | Source |
|---|---|---|---|
| `evaluator.reload_started` | `evaluator` | Reload begins. | `Evaluator.Reload` |
| `evaluator.reload_completed` | `evaluator` | Reload finishes successfully. | `Evaluator.Reload` |
| `evaluator.reload_failed` | `evaluator` | Reload fails (e.g., DB unreachable). | `Evaluator.Reload` |

### Evaluation events

| event_type | entity_type | When emitted | Source |
|---|---|---|---|
| `evaluation.persisted` | `evaluation` | An `/evaluate?persist=true` call writes violations. | API handler |
| `evaluation.executed` | `evaluation` | An `/evaluate` call completes. Opt-in. | API handler |

`evaluation.executed` is OFF by default. Enable via environment variable
`AUDIT_EVALUATIONS=true`. When off, individual evaluations do not produce
audit log entries (only persistence does).

## detail_json schemas

### policy.created

```json
{
  "version": 1,
  "irHash": "<sha256 hex>",
  "changeNote": "<optional text>"
}
```

### policy.updated

```json
{
  "fromVersion": 1,
  "toVersion": 2,
  "irHash": "<sha256 hex>",
  "previousIrHash": "<sha256 hex>",
  "changeNote": "<optional text>"
}
```

### policy.archived

```json
{
  "version": 2,
  "reason": "<text from request>"
}
```

### policy.compile_failed

```json
{
  "version": 2,
  "error": "<error string from compiler>"
}
```

### policy.updated_with_active_overrides

```json
{
  "fromVersion": 1,
  "toVersion": 2,
  "affectedOverrides": [
    { "overrideId": "01HZ...", "projectId": "proj-x" }
  ]
}
```

### override.created

```json
{
  "policyId": "POL-LIC-001",
  "projectId": "proj-x",
  "action": "change_severity",
  "newSeverity": "WARN",
  "justification": "<text>",
  "expiresAt": "2026-08-14T00:00:00Z",
  "createdAgainstVersion": 1
}
```

### override.revoked

```json
{
  "policyId": "POL-LIC-001",
  "projectId": "proj-x",
  "reason": "<text from request>"
}
```

### override.expired

```json
{
  "policyId": "POL-LIC-001",
  "projectId": "proj-x",
  "expiresAt": "2026-08-14T00:00:00Z"
}
```

### violation.suppressed and violation.resolved

```json
{
  "policyId": "POL-LIC-001",
  "componentName": "log4j-core",
  "componentVersion": "2.14.1",
  "reason": "<text from request>"
}
```

### evaluator.reload_started

```json
{
  "trigger": "polling"
}
```

`trigger` is one of: `polling`, `api`, `startup`.

### evaluator.reload_completed

```json
{
  "trigger": "polling",
  "policiesLoaded": 28,
  "policiesSkipped": 2,
  "durationMs": 1842
}
```

### evaluator.reload_failed

```json
{
  "trigger": "polling",
  "error": "<error string>"
}
```

### evaluation.persisted

```json
{
  "projectId": "proj-x",
  "inputHash": "<sha256 hex>",
  "violationsPersisted": 7
}
```

### evaluation.executed (opt-in)

```json
{
  "projectId": "proj-x",
  "inputHash": "<sha256 hex>",
  "stats": {
    "durationMs": 142,
    "policiesRun": 28,
    "violationsOut": 7
  }
}
```

## Read API

The audit log is read-only via API. See `09-rest-api.md` for endpoints.

## Retention

The spec does NOT define a retention/rotation policy. The audit log grows
monotonically. For deployments with strict compliance requirements
(SOC 2, ISO 27001), the recommended approach is:

1. Export events to an external immutable store (AWS S3 with object lock,
   a dedicated SIEM, etc.) using a scheduled job.
2. After export, delete old rows from the local table via a maintenance
   script run by the operator (NOT exposed via API).

This export pipeline is out of scope for the MVP.

## Implementation notes

### Single source of truth for event types

Define a constants file with all valid event types:

```go
package audit

const (
    EventPolicyCreated  = "policy.created"
    EventPolicyUpdated  = "policy.updated"
    EventPolicyArchived = "policy.archived"
    // ...
)

var validEventTypes = map[string]bool{
    EventPolicyCreated:  true,
    EventPolicyUpdated:  true,
    // ...
}
```

`Log` and `LogTx` validate `EventType` against this set and return an error
for unknown values. This catches typos at runtime and prevents the log
from being polluted by ad-hoc event types.

### Detail struct types

For each event type, define a Go struct:

```go
type PolicyUpdatedDetail struct {
    FromVersion    int    `json:"fromVersion"`
    ToVersion      int    `json:"toVersion"`
    IRHash         string `json:"irHash"`
    PreviousIRHash string `json:"previousIrHash"`
    ChangeNote     string `json:"changeNote,omitempty"`
}
```

This is recommended but not required. The interface accepts `interface{}`
to keep flexibility. Strongly-typed details make consumers easier to write.

### PII considerations

Justifications, change notes, and reasons may contain text written by
humans. The spec advises:

- Do NOT embed full SBOMs or input data in `detail_json` (too large, too
  noisy).
- Avoid embedded credentials or tokens (review at code-review time).
- Audit log entries may be exported and viewed by operators outside the
  immediate team. Treat the content as semi-public.

## Required tests

- Every documented event type can be written and read back.
- Unknown event types are rejected by Log/LogTx.
- LogTx writes within an existing transaction; rollback discards the audit row.
- Log (non-Tx) writes its own transaction.
- detail_json round-trip: serialized and re-parsed structures match.
- Each repository operation that should emit an event actually does so
  (integration test).
- Read API: only GET methods exist; POST/PUT/DELETE return 405.
- Read API: filter by event_type, entity_id, time range work as documented.
- Audit log immutability: no public method can update or delete an entry.
