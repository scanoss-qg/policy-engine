# REST API

The HTTP API contract. All endpoints are JSON in, JSON out, versioned under
`/api/v1/`. Implemented with the `gin` framework.

## Conventions

- **Versioning**: all endpoints under `/api/v1/`. Breaking changes go to `/api/v2/`.
- **Content type**: `application/json` for requests with body and all responses.
- **Authentication**: required on all endpoints except `/health` and `/ready`.
  The auth mechanism is implementation-defined; the spec only requires that
  the middleware populates a request context value with the actor identity
  (used in audit_log).
- **Authorization**: three canonical roles (`viewer`, `policy-author`, `admin`).
  The mapping from auth identity to role is implementation-defined.
- **Request IDs**: clients MAY send `X-Request-ID`. The server echoes it on
  the response. If absent, the server generates one.
- **Idempotency**: mutating endpoints accept optional `Idempotency-Key` header.

## Error response shape

All non-2xx responses use this exact shape:

```json
{
  "error": {
    "code": "policy.validation_failed",
    "message": "Human-readable description.",
    "details": [
      { "field": "expression.operator", "issue": "unknown operator FOOBAR" }
    ]
  }
}
```

The `details` array is optional and used primarily for validation errors
where multiple fields may be invalid. The `code` is the stable string for
programmatic handling; `message` is for human consumption.

## Error codes

Canonical list. Adding a new code is a contract change.

- `catalog.unknown_subject`
- `catalog.unknown_operator`
- `catalog.unknown_resolution`
- `policy.not_found`
- `policy.id_conflict`
- `policy.validation_failed`
- `policy.compile_failed`
- `policy.version_not_found`
- `evaluation.runtime_error`
- `evaluation.timeout`
- `violation.not_found`
- `violation.invalid_state_transition`
- `override.not_found`
- `override.already_exists`
- `override.policy_not_enterprise`
- `override.invalid_action`
- `auth.unauthorized`
- `auth.forbidden`
- `system.unavailable`
- `system.internal_error`

## HTTP status code mapping

| Code | When |
|---|---|
| 200 | Successful read or successful no-create write. |
| 201 | Resource created. |
| 204 | Successful with no body (state transition). |
| 400 | Malformed request or validation failure. |
| 401 | Missing or invalid authentication. |
| 403 | Authenticated but not permitted. |
| 404 | Resource not found. |
| 409 | Conflict (duplicate id, etc.). |
| 422 | Idempotency-Key reuse with different body. |
| 429 | Rate limited (if implemented). |
| 500 | Unexpected error. |
| 503 | Service not ready. |

## Endpoint groups

### Catalogs (read-only)

```
GET /api/v1/catalogs
GET /api/v1/catalogs/subjects
GET /api/v1/catalogs/operators
GET /api/v1/catalogs/resolutions
```

Role: `viewer` or higher.

Response `GET /api/v1/catalogs`:

```json
{
  "subjects": [
    { "path": "project.licenses", "type": "[]string" },
    { "path": "component.age", "type": "duration" }
  ],
  "operators": [
    {
      "name": "EQUALS",
      "subjectTypes": ["string", "number"],
      "valueTypes": ["string", "number"],
      "resolution": "forbidden"
    }
  ],
  "resolutions": [
    { "name": "osadl-matrix", "description": "..." }
  ]
}
```

### Policies

```
POST   /api/v1/policies                              Create new policy. 201 on success.
GET    /api/v1/policies                              List active policies (paginated).
GET    /api/v1/policies/{id}                         Get current active version.
GET    /api/v1/policies/{id}/versions                List version history.
GET    /api/v1/policies/{id}/versions/{version}      Get specific version.
PUT    /api/v1/policies/{id}                         Update (creates new version).
POST   /api/v1/policies/{id}/archive                 Archive active version.
POST   /api/v1/policies/validate                     Validate IR without saving.
```

Role: `viewer` for GET, `policy-author` for write operations.

#### POST /api/v1/policies

Request body: the full IR JSON.

```json
{
  "apiVersion": "policy.scanoss.io/v0",
  "kind": "Policy",
  "metadata": { "id": "POL-LIC-001", "version": 1, ... },
  "match": null,
  "expression": { ... },
  "evidence": { ... }
}
```

Response 201:

```json
{
  "policy": {
    "id": "POL-LIC-001",
    "version": 1,
    "status": "active",
    "createdAt": "2026-05-14T16:42:31Z",
    "createdBy": "user@example.com",
    "ir": { /* full IR */ }
  }
}
```

Errors:
- 400 with `policy.validation_failed`: IR failed validation. `details` lists field errors.
- 409 with `policy.id_conflict`: a policy with this id already exists.

#### PUT /api/v1/policies/{id}

Body: full IR JSON (same shape as POST). Creates a new version, archives the
previous active version. Idempotent: if the new IR hash matches the active
version, returns the existing version with 200 status (no new version).

When the policy has active overrides, the response is enriched:

```json
{
  "policy": { ... },
  "affectedOverrides": [
    {
      "id": "01HZ...",
      "projectId": "proj-x",
      "createdAgainstVersion": 1,
      "createdAt": "2026-05-14T...",
      "justification": "..."
    }
  ]
}
```

If `affectedOverrides` is non-empty, an audit event
`policy.updated_with_active_overrides` is written.

#### POST /api/v1/policies/validate

Body: full IR JSON. Does NOT persist anything.

Response 200:
```json
{ "valid": true }
```

Response 400:
```json
{
  "error": {
    "code": "policy.validation_failed",
    "message": "...",
    "details": [...]
  }
}
```

#### GET /api/v1/policies

Cursor-based pagination.

Query parameters: `limit` (default 50, max 500), `cursor` (opaque).

Response:
```json
{
  "policies": [ /* each with the same shape as single-policy response */ ],
  "pagination": {
    "limit": 50,
    "nextCursor": "eyJpZCI6IjAxSFp..."
  },
  "totalCount": 234
}
```

### Evaluation

```
POST /api/v1/evaluate
```

Role: `viewer` or higher.

Request body:

```json
{
  "input": {
    "project": { ... },
    "components": [ ... ]
  },
  "options": {
    "includeSkipped": true,
    "computeInputHash": true,
    "includeDisabled": false
  }
}
```

Query parameter: `persist` (boolean, default false). When true, persist
violations to storage.

Query parameter: `includeDisabled` (boolean, default false). When true,
response includes violations that were dropped by `disable` overrides.

Response 200:

```json
{
  "result": {
    "violations": [ /* see 07-violation-output.md */ ],
    "disabledByOverride": [ /* only when includeDisabled=true */ ],
    "skipped": [
      { "policyId": "POL-XYZ", "reason": "runtime_error", "detail": "..." }
    ],
    "stats": {
      "durationMs": 142,
      "policiesRun": 28,
      "policiesSkipped": 2,
      "componentsIn": 156,
      "violationsOut": 7
    }
  }
}
```

Errors:
- 400 with `evaluation.runtime_error`: the evaluator returned a runtime error
  (e.g., resolution data unavailable).
- 504 with `evaluation.timeout`: the request exceeded the server's deadline.

### Violations

```
GET    /api/v1/violations                    List with filters (paginated).
GET    /api/v1/violations/{id}               Get a single violation.
POST   /api/v1/violations/{id}/suppress      Transition to suppressed.
POST   /api/v1/violations/{id}/resolve       Transition to resolved.
```

Role: `viewer` for GET, `policy-author` for state transitions.

#### GET /api/v1/violations

Query parameters:
- `policyId`, `projectId`, `state`, `severity` (filters).
- `since`, `until` (ISO 8601 timestamps, filter by `evaluated_at`).
- `limit`, `cursor` (pagination).

Response:
```json
{
  "violations": [ /* each per 07-violation-output.md */ ],
  "pagination": { "limit": 50, "nextCursor": "..." },
  "totalCount": 234
}
```

#### POST /api/v1/violations/{id}/suppress and /resolve

Request body:
```json
{ "reason": "Justification text" }
```

Response 204 on success.

Errors:
- 404 with `violation.not_found`.
- 400 with `violation.invalid_state_transition`: cannot suppress a resolved
  violation, etc.

### Overrides

```
POST   /api/v1/overrides                     Create.
GET    /api/v1/overrides                     List with filters.
GET    /api/v1/overrides/{id}                Get specific.
POST   /api/v1/overrides/{id}/revoke         Transition to revoked.
```

Role: `policy-author` or higher for write, `viewer` for read.

#### POST /api/v1/overrides

Request body:
```json
{
  "policyId": "POL-LIC-001",
  "projectId": "my-internal-tool",
  "action": "change_severity",
  "newSeverity": "WARN",
  "justification": "Project is internal-only, not distributed.",
  "expiresAt": "2026-08-14T00:00:00Z"
}
```

Validations:
- `policyId` exists and is enterprise scope.
- `projectId` non-empty.
- `action` is `change_severity` or `disable`.
- If `action=change_severity`: `newSeverity` MUST be FAIL/WARN/INFO.
- If `action=disable`: `newSeverity` MUST be absent.
- `justification` non-empty.
- `expiresAt`, if present, MUST be in the future.
- No active override exists for (policyId, projectId).

Response 201:
```json
{
  "override": {
    "id": "01HZ...",
    "policyId": "POL-LIC-001",
    "projectId": "my-internal-tool",
    "action": "change_severity",
    "newSeverity": "WARN",
    "justification": "...",
    "createdBy": "user@example.com",
    "createdAt": "2026-05-14T16:42:31Z",
    "createdAgainstVersion": 1,
    "state": "active",
    "expiresAt": "2026-08-14T00:00:00Z"
  }
}
```

Errors:
- 400 with `override.invalid_action`: malformed action or severity combo.
- 400 with `override.policy_not_enterprise`: target policy is project-scoped.
- 404 with `policy.not_found`.
- 409 with `override.already_exists`.

#### POST /api/v1/overrides/{id}/revoke

Request body:
```json
{ "reason": "No longer needed; project deprecated." }
```

Response 204.

### Audit log (read-only)

```
GET /api/v1/audit               List with filters.
GET /api/v1/audit/{id}          Get specific event.
```

Role: `viewer` or higher.

Query parameters: `eventType`, `entityType`, `entityId`, `actor`, `since`,
`until`, `limit`, `cursor`.

Response:
```json
{
  "events": [
    {
      "id": "01HZ...",
      "eventType": "policy.updated",
      "entityType": "policy",
      "entityId": "POL-LIC-001",
      "detail": { /* schema per event_type, see 12-audit-log.md */ },
      "actor": "user@example.com",
      "occurredAt": "2026-05-14T16:42:31Z"
    }
  ],
  "pagination": { "limit": 100, "nextCursor": "..." }
}
```

The audit log is read-only via API. No POST/PUT/DELETE.

### System

```
GET  /api/v1/health      Liveness (no auth).
GET  /api/v1/ready       Readiness (no auth).
GET  /api/v1/info        Build version, loaded policies count.
POST /api/v1/reload      Trigger evaluator reload.
```

Role: `admin` for `/reload`. `/info` available to `viewer` or higher.

`/health`: returns 200 with `{"status": "ok"}`. Used by liveness probes.

`/ready`: returns 200 if evaluator has loaded policies and DB is reachable;
503 otherwise. Used by readiness probes and load balancers.

`/info`:
```json
{
  "version": "0.1.0",
  "buildCommit": "abc123",
  "evaluator": {
    "loadedPolicies": 28,
    "lastReload": "2026-05-14T16:42:31Z",
    "lastReloadDurationMs": 1842
  }
}
```

`/reload`: triggers `evaluator.Reload()` synchronously. Returns 200 with
the new stats, or 500 if reload failed.

## Pagination

Cursor-based. The server encodes the position (typically `(timestamp, id)`)
in an opaque base64 string. Clients pass the cursor back via `?cursor=...`
to get the next page. The cursor is stable across inserts: paginating while
new records are being added does not produce duplicates or skips.

Defaults:
- `limit`: 50.
- Maximum `limit`: 500.

## Authentication

The spec defines the **contract** but not the implementation. The deployer
implements an HTTP middleware that:

1. Extracts identity from the request (Authorization header, mTLS, JWT, etc.).
2. Determines the role (viewer/policy-author/admin) based on identity.
3. Sets context values: `ctx_actor` (identity string), `ctx_role` (role).
4. Returns 401 if authentication failed.

The router then applies a per-endpoint role check, returning 403 if the
role is insufficient.

For development and testing, a no-op middleware that sets `actor=anonymous`
and `role=admin` is acceptable.

## OpenAPI generation

The spec recommends generating an OpenAPI document from the gin handlers
using a tool such as `swaggo/swag` or hand-written annotations.
The generated `openapi.yaml` is committed to the repository and updated
on every API change. The spec does NOT specify the exact tool; the deployer
chooses.

## Required tests

- Each endpoint returns the documented status code for success.
- Each endpoint returns the documented error code for documented failure modes.
- Pagination: cursor produces stable iteration across inserts.
- Idempotency-Key: repeated requests with same key return the original response.
- Validate endpoint: identical validation behavior to actual create.
- Evaluate without persist: nothing written to violations table.
- Evaluate with persist=true: violations exist in DB after the call.
- Update policy with active overrides: response includes affectedOverrides.
- Audit log endpoint: only GET methods exist; POST returns 405.
- /health works without authentication.
- /ready returns 503 before initial reload.
