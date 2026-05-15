# Architecture

System-wide map. Read this first.

## What the system does

Given a project's Software Bill of Materials (SBOM) or equivalent inventory,
the policy engine:

1. Compares each component against a configured set of **policies**.
2. Emits **violations** describing what triggered, with **evidence**.
3. Applies **overrides** that modify enterprise-wide policies for specific
   projects.
4. Persists violations and an **audit log** of all state-changing operations.
5. Exposes a REST API for policy management and evaluation.

## Components

```
                           +------------------------------------------+
                           |              REST API (gin)              |
                           | /policies   /evaluate   /violations      |
                           | /overrides  /audit      /catalogs        |
                           +---------+----------------------+---------+
                                     |                      |
                                     v                      v
                           +-------------------+   +------------------+
                           |    Evaluator      |   |   Repositories   |
                           |  (in-process)     |   |  Policy/Override |
                           |                   |   |  Violation/Audit |
                           |  +--------------+ |   +---------+--------+
                           |  |  Compiler    | |             |
                           |  | IR -> Rego   | |             |
                           |  +--------------+ |             |
                           |  +--------------+ |             |
                           |  | Prepared     | |             |
                           |  | Queries map  | |             |
                           |  +--------------+ |             |
                           |  +--------------+ |             |
                           |  | Resolutions  | |             |
                           |  |  (in-memory) | |             |
                           |  +--------------+ |             |
                           +---------+---------+             |
                                     |                       |
                                     v                       v
                           +-------------------------------------------+
                           |            SQL Database                   |
                           |  (SQLite | MySQL | PostgreSQL)            |
                           |  Tables: policy_versions, violations,     |
                           |          overrides, audit_log,            |
                           |          system_state                     |
                           +-------------------------------------------+
```

## Data flow

### Policy creation/update flow

1. Client sends `POST /api/v1/policies` with IR JSON.
2. API handler validates IR against catalogs (synchronous).
3. Repository writes new `policy_versions` row + audit entry in a single
   transaction; increments `system_state.policy_generation`.
4. Handler asynchronously triggers `evaluator.Reload()` (does not block response).
5. Evaluator recompiles all policies, atomically swaps the prepared-queries map.
6. Other replicas (if any) detect the change via polling `policy_generation`
   within `pollInterval` seconds.

### Evaluation flow

1. Client sends `POST /api/v1/evaluate` with input JSON.
2. Evaluator preprocesses input (durations to seconds).
3. Evaluator iterates loaded prepared queries, running each against the input.
4. Each query may produce zero or more violations.
5. Evaluator deduplicates violations by `(policy_id, policy_version, component)`.
6. Evaluator loads active overrides for `input.project.id` and applies them
   (drops disabled, mutates severity for change_severity).
7. Violations are returned. If `?persist=true`, also written to `violations` table.

### Override creation flow

1. Client sends `POST /api/v1/overrides`.
2. API validates the target policy is `enterprise` scope.
3. Repository writes `overrides` row + audit entry in single transaction.
4. No reload of the evaluator is needed (overrides are queried per-evaluation,
   no in-memory cache).

## State boundaries

- **Mutable state in DB**: policy versions, overrides, violations, audit log,
  system_state counter.
- **Mutable state in memory (evaluator)**: prepared queries map, last
  observed `policy_generation`, resolution data. Reconstructable from DB +
  resolution files; no persistence needed.
- **Immutable**: audit log (insert-only), policy versions (insert-only,
  status updates only on active to archived transition).

## Deployment topologies

### Single process (default)

API server and evaluator share memory. The handler triggers `evaluator.Reload()`
directly after writes (M2 mechanism). Polling is a fallback.

### Multi-replica

Multiple instances of the same binary behind a load balancer. Each has its own
evaluator. M2 only reloads the local evaluator; others detect changes via
polling (M4). Window of inconsistency: up to `pollInterval` seconds.

For deployments needing zero inconsistency, a future extension could use
PostgreSQL `LISTEN/NOTIFY` or an external message broker. Not in MVP.

## Concurrency model

- **Evaluate**: safe for concurrent calls. Reads a snapshot of the prepared
  queries map under `sync.RWMutex` read lock.
- **Reload**: builds the new queries map outside the lock; only the atomic
  swap takes the write lock. In-flight `Evaluate` calls complete with their
  old snapshot.
- **DB writes**: each request opens its own transaction. The repository layer
  uses optimistic locking via the `version` column where needed.

## Cross-document references

When a topic spans multiple documents, the canonical home is:

- IR types and catalogs: `01-ir.md`
- Input schema: `02-input-schema.md`
- Compiler stages: `03-compiler.md`
- Match expression: `04-match-expression.md`
- Evaluator API: `05-evaluator.md`
- Resolution loading: `06-resolutions.md`
- Violation struct: `07-violation-output.md`
- DB schema: `08-storage-model.md`
- REST endpoints: `09-rest-api.md`
- Reload semantics: `10-policy-lifecycle.md`
- Override model and application: `11-overrides.md`
- Audit event catalog: `12-audit-log.md`
