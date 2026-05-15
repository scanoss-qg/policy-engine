# Overrides

How project-level overrides modify enterprise policies, and how the
evaluator applies them at runtime.

## Conceptual distinction: override vs suppression

- **Override**: modifies the behavior of an entire policy for a project,
  before any violations are computed. Scope: one policy + one project.
- **Suppression**: marks an already-emitted violation as accepted. Scope:
  one specific violation (one component, one policy version, one moment).

This document covers overrides. Suppression is a state on existing
violations, handled via `ViolationRepository.SetState` and the
`/api/v1/violations/{id}/suppress` endpoint.

## Model

```go
type Override struct {
    ID            string         // ULID
    PolicyID      string         // the enterprise policy being overridden
    ProjectID     string         // the project where the override applies

    Action        OverrideAction // see below
    NewSeverity   *Severity      // required if Action=ChangeSeverity, nil if Disable

    Justification string         // required, non-empty

    CreatedBy     string
    CreatedAt    time.Time
    CreatedAgainstVersion int    // policy version active at creation time (snapshot)

    ApprovedBy  string           // optional; future approval workflow
    ApprovedAt  *time.Time       // optional

    State       OverrideState    // active | expired | revoked
    ExpiresAt   *time.Time       // optional; nil = permanent

    RevokedBy    string
    RevokedAt    *time.Time
    RevokeReason string
}

type OverrideAction string
const (
    ActionChangeSeverity OverrideAction = "change_severity"
    ActionDisable        OverrideAction = "disable"
)

type OverrideState string
const (
    OverrideActive  OverrideState = "active"
    OverrideExpired OverrideState = "expired"
    OverrideRevoked OverrideState = "revoked"
)
```

## Design decisions

### Two actions, no more

- `change_severity`: replaces the policy's severity for this project.
  Example: a policy of severity FAIL emits violations as WARN for this project.
- `disable`: the policy does not apply to this project. No violations are emitted.

Rejected actions (out of scope):
- `redefine_expression`: too powerful, equivalent to a new policy.
- `add_condition`: opens the door to override complexity.

### Justification is required

The `justification` field MUST be non-empty. The API rejects creation with
400 when it is empty. Rationale: every override is a documented exception.
Auditors read these.

### Approval is modeled but not enforced

The `approved_by` / `approved_at` fields exist in the data model. The MVP
does NOT implement a workflow that requires approval; overrides are
`active` immediately on creation. Future extension can add a `pending`
state and an `approve` endpoint without breaking the data model.

### Override applies to policy_id, not policy_version

When the enterprise policy is updated to a new version, the override
remains active. The override carries `created_against_version` for audit
purposes (which version was active when the override was authored), but
the evaluator does NOT check this at runtime.

When a policy with active overrides is updated:
1. The PUT endpoint includes affected overrides in the response.
2. An audit event `policy.updated_with_active_overrides` is written.
3. The operator is expected to review affected overrides proactively.

The system does NOT auto-revoke overrides on policy changes. This is
deliberate: most policy updates are minor refinements that don't invalidate
the override's intent.

### Only enterprise policies can be overridden

Project-scoped policies are already targeted to a specific project. To
modify them, edit the policy itself. The API rejects override creation
when the target policy is `scope.level = project`.

### One active override per (policy_id, project_id)

Cannot have two competing overrides for the same combination. Enforced in
the `Create` transaction (see `08-storage-model.md`).

### Expiration is opt-in

`ExpiresAt` is optional. When nil, the override is permanent until revoked.
When set, the expiration goroutine transitions it to `expired` state on or
shortly after the deadline.

## Application in evaluation

The evaluator applies overrides in **Go, post-Rego evaluation**. The compiler
generates Rego without any override-aware logic; the evaluator's Go layer
adjusts the output.

```go
func applyOverrides(violations []Violation, overrides []Override) []Violation {
    lookup := make(map[string]*Override, len(overrides))
    for i := range overrides {
        if overrides[i].State == OverrideActive {
            lookup[overrides[i].PolicyID] = &overrides[i]
        }
    }

    out := make([]Violation, 0, len(violations))
    for _, v := range violations {
        ov, found := lookup[v.PolicyID]
        if !found {
            out = append(out, v)
            continue
        }

        switch ov.Action {
        case ActionDisable:
            // Drop the violation.
            continue
        case ActionChangeSeverity:
            origSev := v.Severity
            v.Severity = *ov.NewSeverity
            v.OriginalSeverity = &origSev
            v.OverrideID = ov.ID
            v.OverrideAction = string(ov.Action)
            out = append(out, v)
        }
    }
    return out
}
```

Properties:
- Pure function: no mutation of input, no I/O.
- Predictable: one override per policy, looked up by `PolicyID`.
- Defensive: filters by `State == OverrideActive` even though the repo
  should only return active overrides.

### Integration with Evaluate

```go
func (e *evaluator) Evaluate(ctx, in) (EvaluationResult, error) {
    // ... run Rego, get raw violations, dedupe ...

    overrides, err := e.overrideRepo.ListActiveForProject(ctx, in.Project.ID)
    if err != nil {
        return EvaluationResult{}, fmt.Errorf("load overrides: %w", err)
    }

    result.Violations = applyOverrides(rawViolations, overrides)
    return result, nil
}
```

**Failure of override query is fatal for the evaluate.** Returning violations
with un-overridden severity would violate operator intent (a WARN override
returning FAIL is worse than failing the request). The caller can retry.

### No cache of overrides

Each `Evaluate` queries `ListActiveForProject`. For the expected scale
(hundreds of evaluations per day, indexed query), the cost is negligible
(<5ms typical).

If higher throughput becomes a concern, an override cache with invalidation
via a parallel counter in `system_state` is straightforward to add.

### The `?includeDisabled=true` option

By default, violations dropped by `disable` overrides are absent from the
response. The `/api/v1/evaluate?includeDisabled=true` query parameter
includes them in a separate array:

```json
{
  "result": {
    "violations": [ /* effective, post-override */ ],
    "disabledByOverride": [
      {
        "policyId": "POL-CRYP-005",
        "overrideId": "01HX...",
        "component": { ... },
        "evidence": { ... }
      }
    ],
    "stats": { ... }
  }
}
```

Disabled violations are NOT persisted, even when `?persist=true`. They are
shown only when explicitly requested.

## Lifecycle

### Create

```
POST /api/v1/overrides
```

Validation, then a single transaction:
1. Verify target policy exists and is enterprise.
2. Verify no active override exists for (policy_id, project_id).
3. INSERT into `overrides` with `state='active'`.
4. INSERT into `audit_log` with `event_type='override.created'`.
5. COMMIT.

### Revoke

```
POST /api/v1/overrides/{id}/revoke
```

Body includes `reason`. Single transaction:
1. SELECT current state. Must be `active`.
2. UPDATE state to `revoked`, set `revoked_by`, `revoked_at`, `revoke_reason`.
3. INSERT audit event `override.revoked`.

### Expire

The expiration goroutine runs every `expireInterval` (default 60s):

```sql
UPDATE overrides
SET state = 'expired'
WHERE state = 'active' AND expires_at IS NOT NULL AND expires_at <= ?
```

One audit event per expired override is written within the same transaction.

Granularity: an override may live up to `expireInterval` seconds past its
`expires_at` before being marked expired. This is acceptable; the use case
does not require to-the-second precision.

## Required tests

### Override repository
- Create rejects when target policy is project-scoped.
- Create rejects when target policy does not exist.
- Create rejects when an active override exists for (policy_id, project_id).
- Create with empty justification is rejected.
- Create with `action=change_severity` and missing `newSeverity` is rejected.
- Create with `action=disable` and present `newSeverity` is rejected.
- Revoke writes audit event and transitions state.
- ExpireDue transitions only overrides past `expires_at` AND `state=active`.
- ExpireDue writes one audit event per expired override.
- ListActiveForProject returns only `state=active` overrides for the project.
- ListActiveForPolicy returns overrides across all projects.

### applyOverrides function
- `change_severity` modifies severity and preserves original.
- `disable` drops the violation from output.
- No override applicable: violation passes through unchanged.
- Override with state != active: ignored even if repo returns it.
- Multiple violations from different policies: only matching overrides apply.
- Multiple violations from same policy on different components: all get the override.

### API integration
- POST policy with active overrides: response includes `affectedOverrides`.
- Evaluate request: violations have OriginalSeverity/OverrideID when overridden.
- `?includeDisabled=true`: response includes `disabledByOverride` array.
- `?includeDisabled=false`: dropped violations are absent entirely.
- `?persist=true` does NOT persist disabled-by-override violations.
- Override query failure causes Evaluate to fail (no fallback).
