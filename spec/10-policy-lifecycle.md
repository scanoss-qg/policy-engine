# Policy Lifecycle

How the evaluator stays in sync with the policy store across single-process
and multi-replica deployments.

## The problem

The evaluator maintains compiled, prepared Rego queries in memory. When
policies change in the database (via API), the in-memory state must be
refreshed. The mechanism must work in:

1. **Single process**: API and evaluator share memory. Reload triggered
   directly after writes.
2. **Multi-replica**: each replica has its own evaluator. Writes happen
   on one replica; others must learn about them.

## Mechanisms

The system combines two mechanisms:

### M2: API-initiated immediate reload

When an API handler successfully writes to the policy store (POST, PUT,
Archive), it triggers `evaluator.Reload()` for the LOCAL evaluator in a
goroutine:

```go
go func() {
    ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
    defer cancel()
    if err := h.evaluator.Reload(ctx); err != nil {
        h.logger.Error("post-save reload failed", "err", err)
    }
}()
```

The reload runs asynchronously: the API response is not blocked on it. If
the reload fails, the next polling cycle (M4) will retry. The policy is
already persisted regardless.

Properties:
- Zero latency in single-process deployments.
- Only affects the receiving replica in multi-replica.
- Failure is non-fatal: the save still succeeded.

### M4: Polling fallback

Every replica runs a polling loop (the `pollLoop` goroutine in the
evaluator):

```go
ticker := time.NewTicker(e.pollInterval)
for {
    select {
    case <-ticker.C:
        current, err := e.systemState.GetPolicyGeneration(ctx)
        if err != nil {
            e.logger.Error("version check failed", "err", err)
            continue
        }
        if current != e.lastGeneration {
            if err := e.Reload(ctx); err != nil {
                e.logger.Error("scheduled reload failed", "err", err)
                continue
            }
            e.lastGeneration = current
        }
    case <-e.stopCh:
        return
    case <-ctx.Done():
        return
    }
}
```

The polling query (`SELECT value FROM system_state WHERE key='policy_generation'`)
is a single-row indexed lookup. Cost: microseconds.

Properties:
- Catches changes made by other replicas.
- Bounded latency: up to `pollInterval` seconds.
- Cheap: trivial DB query.
- Works with any SQL engine.

## The version marker

A single counter in the `system_state` table:

```sql
CREATE TABLE system_state (
    key   VARCHAR(64) PRIMARY KEY,
    value INTEGER NOT NULL
);
INSERT INTO system_state (key, value) VALUES ('policy_generation', 0);
```

Every policy mutation (Save, Archive) increments this counter within the
same transaction:

```sql
UPDATE system_state SET value = value + 1 WHERE key = 'policy_generation';
```

This is portable, atomic, and works on all three target databases.

### Why a counter and not max(created_at)

- Counter is monotonic; max(created_at) can have collisions in fast saves.
- Counter detects archives (which may not insert a new row).
- A single UPDATE is cheap and atomic.

## Configuration

```go
type Option func(*config)

func WithPollInterval(d time.Duration) Option
```

Defaults:
- `pollInterval`: 5 seconds.
- Set to 0 to disable polling entirely. Useful for tests and CLI mode where
  only M2 is needed.

## Reload algorithm

Whether triggered by M2 or M4, `Reload()` does the same work:

1. Read `policy_generation` from `system_state`. Cache as `newGeneration`.
2. Call `repo.ListActive(ctx)`.
3. Call `resolutions.Load(ctx)`.
4. For each policy: compile, prepare query. Skip on error.
5. Atomically swap the prepared queries map.
6. Update `e.lastGeneration = newGeneration`.
7. Log summary.

The reload is **complete**, not incremental: all policies are recompiled
and re-prepared every time. Rationale:

- For 30 policies, full reload takes about 1-2 seconds.
- Incremental reload requires diffing logic, partial cache invalidation,
  and is a frequent source of subtle bugs.
- Reload frequency is low (event-driven via M2, fallback via M4).

If policy count grows to hundreds and reload latency becomes a problem,
incremental reload is an optimization that can be added without changing
the API contract.

## Concurrency and consistency

### Concurrent Reload + Evaluate

`Reload` builds the new prepared map OUTSIDE the lock. Only the swap takes
the write lock:

```go
// expensive work, no lock
newQueries := compileAll(policies)

// brief critical section
e.mu.Lock()
e.queries = newQueries
e.lastReload = time.Now()
e.mu.Unlock()
```

In-flight `Evaluate` calls already hold a read-lock'd snapshot of the OLD
map; they complete with it. Next `Evaluate` sees the NEW map.

### Concurrent PUT requests

Two PUTs to different policies execute in parallel, each in its own
transaction. Each increments `policy_generation`. Each triggers a local
reload. The reloads see the latest state of all policies (they re-read
`ListActive` each time).

Two PUTs to the SAME policy: the unique constraint on `(policy_id, version)`
serializes them. The losing transaction retries with a new version number.

### Eventual consistency in multi-replica

When replica A receives a PUT:
1. A's transaction commits, incrementing `policy_generation`.
2. A's local reload starts immediately (M2). Within milliseconds.
3. Replicas B and C continue with their cached policy set.
4. Within `pollInterval` (5s default), B and C detect the new generation
   and trigger their own reloads.

Window of inconsistency: up to `pollInterval` seconds. During this window,
different replicas may produce different evaluation results for the same
input. Clients SHOULD tolerate this.

Mitigations for stricter consistency (NOT in MVP):
- Sticky sessions (load balancer routes a project to a specific replica).
- PostgreSQL `LISTEN/NOTIFY` for instant cross-replica notification.
- Read-after-write consistency: API returns a generation number; clients
  pass it on subsequent reads, replicas wait until they reach that
  generation before responding.

## Failure modes

| Failure | Behavior |
|---|---|
| Initial reload fails at startup | Fatal. Process exits. |
| M2 reload (post-PUT) fails | Logged; save not rolled back. M4 will retry. |
| M4 reload fails | Logged. Previous query set retained. Next tick retries. |
| `repo.ListActive` fails | Reload returns error; previous state retained. |
| `resolutions.Load` fails | Same as above. |
| Single policy fails to compile | Logged + audit event. Other policies still load. |

## Override expiration loop

A separate goroutine handles override expiration. Independent of the
polling loop because it has different cadence requirements (no urgency).

```go
ticker := time.NewTicker(e.expireInterval)
for {
    select {
    case <-ticker.C:
        n, err := e.overrideRepo.ExpireDue(ctx, time.Now().UTC())
        if err != nil {
            e.logger.Error("expire overrides failed", "err", err)
            continue
        }
        if n > 0 {
            e.logger.Info("overrides expired", "count", n)
        }
    case <-e.stopCh:
        return
    case <-ctx.Done():
        return
    }
}
```

Default `expireInterval`: 60 seconds. Set to 0 to disable.

`ExpireDue` writes one audit event per expired override (within the same
transaction as the state update).

## Required tests

- M2: after a successful PUT, `Reload()` is called within 100ms.
- M2: if Reload fails, the API response succeeds; the save is not reverted.
- M4: when `policy_generation` changes, polling triggers Reload within `pollInterval`.
- M4: when `policy_generation` does not change, polling does NOT trigger Reload.
- Reload is atomic: concurrent Evaluates complete cleanly (no partial state).
- Reload after `repo.ListActive` failure: previous state retained.
- Stopping the evaluator cleanly terminates both goroutines.
- `pollInterval=0` disables polling; M2 still works.
- `expireInterval=0` disables expiration; overrides past `expires_at` remain active.
- Two replicas with the same DB converge within `pollInterval` after a write.
