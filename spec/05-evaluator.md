# Evaluator

The evaluator is the public API of the policy engine runtime. It loads
policies from the repository, compiles them once, keeps them ready, and
evaluates inputs against the full set.

## Public interface

```go
package evaluator

type Evaluator interface {
    // Evaluate runs all loaded policies against the input and returns violations.
    // Returns an error only if evaluation itself fails (e.g., resolution lookup
    // error). Per-policy runtime errors go into Result.Skipped, not the error.
    Evaluate(ctx context.Context, in input.EvaluationInput) (EvaluationResult, error)

    // Reload re-fetches policies from the repository and re-prepares queries.
    // Safe to call while Evaluate is in flight; the swap is atomic.
    Reload(ctx context.Context) error

    // Start begins the background polling loop (see 10-policy-lifecycle.md).
    Start(ctx context.Context)

    // Stop terminates the background polling loop. Safe to call multiple times.
    Stop()

    // Stats returns runtime metrics.
    Stats() Stats
}
```

## Result types

```go
type EvaluationResult struct {
    Violations []Violation     `json:"violations"`
    Skipped    []SkippedPolicy `json:"skipped,omitempty"`
    Stats      EvalStats       `json:"stats"`
}

type SkippedPolicy struct {
    PolicyID string `json:"policyId"`
    Reason   string `json:"reason"`   // "runtime_error" | "malformed_output"
    Detail   string `json:"detail"`
}

type EvalStats struct {
    DurationMS      int64 `json:"durationMs"`
    PoliciesRun     int   `json:"policiesRun"`
    PoliciesSkipped int   `json:"policiesSkipped"`
    ComponentsIn    int   `json:"componentsIn"`
    ViolationsOut   int   `json:"violationsOut"`
}

type Stats struct {
    LoadedPolicies       int
    LastReload           time.Time
    LastReloadDurationMS int64
    TotalEvaluations     int64
    TotalViolations      int64
}
```

The `Violation` struct is defined in `07-violation-output.md`.

## Constructor

```go
func New(
    repo PolicyRepository,
    resolutions ResolutionStore,
    overrides OverrideRepository,
    opts ...Option,
) (Evaluator, error)
```

The constructor does NOT load policies. Loading is explicit via `Reload`. This
makes `New` cheap and side-effect-free. A typical bootstrap calls `New` then
`Reload` immediately, but the separation enables testing without DB access.

Options (functional pattern):

```go
type Option func(*config)

func WithLogger(logger *slog.Logger) Option
func WithPollInterval(d time.Duration) Option       // 0 = disabled
func WithExpireInterval(d time.Duration) Option     // override expiration loop
func WithRegoOptions(opts ...func(*rego.Rego)) Option
```

Defaults:
- Logger: `slog.Default()`.
- PollInterval: 5 seconds.
- ExpireInterval: 60 seconds.

## Lifecycle

### Construction

```go
ev, err := evaluator.New(policyRepo, resolutions, overrideRepo,
    evaluator.WithLogger(logger),
    evaluator.WithPollInterval(5 * time.Second),
)
```

### Initial load

```go
if err := ev.Reload(ctx); err != nil {
    log.Fatal("initial reload failed:", err)
}
```

The initial reload is fatal if it fails: the system has no usable state.
Subsequent reloads (triggered or polled) are NOT fatal on failure; the
previous query set is retained.

### Start background loops

```go
ev.Start(ctx)
```

Starts:
- The polling loop (if `pollInterval > 0`).
- The override expiration loop (if `expireInterval > 0`).

Both run in goroutines and terminate when `ctx` is canceled or `Stop()` is
called.

### Shutdown

```go
ev.Stop()
```

Terminates background goroutines. Safe to call multiple times. In-flight
`Evaluate` calls are NOT canceled by `Stop()`; they complete normally.

## Reload semantics

```go
func (e *evaluator) Reload(ctx context.Context) error
```

Steps:

1. `policies = repo.ListActive(ctx)`. On error, return immediately. Previous
   state is retained.
2. `data = resolutions.Load(ctx)`. On error, return immediately. Previous
   state is retained.
3. For each policy:
   a. `rego, err = compiler.Compile(&p)`. If err, log, append to skipped list,
      continue.
   b. `query, err = prepareQuery(ctx, rego, data, p.Metadata.ID)`. If err,
      log, append to skipped list, continue.
   c. Store `(p, query)` in the new prepared map.
4. Atomically swap the prepared map under write lock.
5. Update `lastReload` timestamp.
6. Log summary: loaded count, skipped count, duration.

**A single policy that fails to compile or prepare does NOT abort the reload.**
Other policies still load. The skipped policy is logged with its error and
recorded in the audit log via `evaluator.compile_failed`.

The empty-result case (`repo.ListActive` returns 0 policies) is treated as a
valid state: the evaluator runs with zero policies and `Evaluate` returns
empty results. This handles the bootstrap case (fresh database).

### Atomic swap

```go
// Under sync.RWMutex
e.mu.Lock()
e.queries = newQueries
e.lastReload = time.Now()
e.mu.Unlock()
```

In-flight `Evaluate` calls hold a read-lock'd snapshot of the old map and
complete with it. The next `Evaluate` sees the new map.

## Evaluate semantics

```go
func (e *evaluator) Evaluate(ctx context.Context, in input.EvaluationInput) (EvaluationResult, error)
```

Steps:

1. Snapshot the queries map under read lock; release lock.
2. Preprocess input: convert `Age` to `AgeSeconds` where missing.
3. Compute `InputHash` (sha256 of canonical JSON of the input).
4. For each policy in the snapshot:
   a. Evaluate the policy's prepared query against the input.
   b. On error: append to `Skipped[]` with reason `runtime_error`.
   c. On success: parse violations from the Rego result, append to a working
      list.
5. Deduplicate violations by `(PolicyID, PolicyVersion, ComponentRef)`.
   See `07-violation-output.md`.
6. Apply overrides: load active overrides for `input.project.ID`, then call
   `applyOverrides(violations, overrides)`. See `11-overrides.md`.
   - If `overrides.ListActiveForProject` fails, return error (do NOT fall back).
7. Construct `EvaluationResult` with violations, skipped, and stats.
8. Return.

The evaluator does NOT persist violations. Persistence is the caller's
choice (see `09-rest-api.md` for the API's behavior with `?persist=true`).

## Per-policy error handling

If a single policy's `Eval` fails at runtime (e.g., a Rego error like
division by zero in a custom function, or a missing data path), the
evaluator:

1. Logs the error with `policy_id` and the error string.
2. Records a `SkippedPolicy` entry with `reason: "runtime_error"`.
3. Continues with the next policy.

The overall `Evaluate` does NOT return an error in this case. The caller
sees `Skipped[]` populated and can decide how to handle it (fail-on-skip
policy, ignore, log, etc.).

## Concurrency guarantees

- `Evaluate` is safe for concurrent calls.
- `Reload` is safe to call while `Evaluate` calls are in flight.
- `Start` and `Stop` are NOT safe to call concurrently with each other
  (call once each from a single coordinator goroutine).
- `Stats()` is safe for concurrent calls.

## Timeout handling

The evaluator does not impose its own timeout. It respects `ctx.Done()`
in all DB calls and in `rego.Eval`. The caller (API handler, CLI) is
responsible for setting an appropriate deadline.

Recommendation: API handlers set a context with a deadline of 30 seconds
per evaluation call. Lower for interactive paths.

## Required tests

- `New` does not access the DB or resolutions store.
- `Reload` populates the queries map from the repository.
- `Reload` continues despite one policy failing to compile (skipped, logged).
- `Reload` is atomic: a failed `repo.ListActive` retains previous state.
- `Reload` is atomic: a failed `resolutions.Load` retains previous state.
- `Evaluate` returns empty result when no policies are loaded.
- `Evaluate` collects violations from multiple policies.
- `Evaluate` deduplicates by (policy_id, version, component).
- `Evaluate` applies overrides; a `disable` override drops the violation.
- `Evaluate` adds `OriginalSeverity` and `OverrideID` when severity is changed.
- `Evaluate` fails if `ListActiveForProject` fails (no fallback).
- Concurrent `Evaluate` calls during `Reload` complete with old or new
  state, never a partial mix.
- `Start` and `Stop` cleanly manage the background goroutine.
- Polling loop triggers `Reload` when `policy_generation` changes.
