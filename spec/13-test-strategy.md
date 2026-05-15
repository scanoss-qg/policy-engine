# Test Strategy

What to test and how. Each spec document already lists per-module test
requirements; this document consolidates the overall strategy.

## Test layers

### Unit tests (per package)

- One test file per source file: `foo.go` paired with `foo_test.go`.
- Pure functions: table-driven tests with cases covering happy path, edge
  cases, and error conditions.
- Stateful types: use `testing.T` setup/teardown patterns.
- No external dependencies (no DB, no network).
- Run with `go test ./<package>/...`.

### Integration tests (per subsystem)

- One file under `tests/integration/`.
- Use SQLite (`modernc.org/sqlite`) in `:memory:` mode for DB tests. Fast,
  no setup, no teardown.
- Each test gets a fresh DB; tests do not share state.
- Use real repositories, real evaluator, real compiler. No mocks for these.
- HTTP handlers: use `httptest.NewServer` + `http.DefaultClient` against
  a fresh router.

### End-to-end tests

- Under `tests/e2e/`.
- A test binary spins up the full server (gin router, evaluator, DB).
- Tests issue real HTTP requests via the public API.
- Cover one complete user journey: create policy, evaluate input, query
  violations, create override, re-evaluate, suppress a violation.

### Snapshot tests for generated Rego

- Compiler tests use golden files: `testdata/expected/<policy_id>.rego`.
- The test runs `Compile`, compares byte-for-byte against the golden file.
- Update mechanism: set `UPDATE_GOLDEN=1` env var to regenerate.
- This catches subtle changes in Rego generation that would slip past
  string-contains assertions.

## Fixtures

Shared fixtures live under `testdata/`:

```
testdata/
+- policies/
|  +- policy-license-incompat.json
|  +- policy-crossed.json
|  +- policy-with-match.json
+- inputs/
|  +- evaluation-input-sample.json
|  +- input-with-gpl-component.json
|  +- input-internal-project.json
+- resolutions/
|  +- osadl-matrix-sample.json
|  +- nist-insecure-algorithms.json
+- expected/
   +- pol_lic_001.rego
   +- pol_mixed_001.rego
```

Reuse across test files. Do NOT hardcode policy or input JSON in test code.

## What each module MUST test

### `ir` package

- JSON round-trip for `Policy`, `Expression`, `Value`, `Metadata`.
- Reject invalid `apiVersion`, `kind`, `severity`, `scope`.
- Reject `version < 1`.
- Value envelope: exactly one of `{literal, ref}`.
- Catalogs exposed via package-level vars.
- `ParseISO8601Duration`: P5Y, P30D, P1Y6M, PT12H, edge cases, invalid.

### `input` package

- JSON round-trip for `EvaluationInput`, `Project`, `Component`.
- Adapter test: CycloneDX BOM in, valid `EvaluationInput` out.
- Adapter populates `AgeSeconds` from `Age`.
- Multiple licenses preserved as array.

### `compiler` package

Tests already specified in `03-compiler.md`. Summary:

- Compile license policy: matches golden file byte-for-byte.
- Compile crossed policy: 2 rule branches, expected leaf distribution.
- Compile with match: match guards appear in each branch.
- Validate rejects each documented error case.
- Format is idempotent.
- Resolution name sanitization.
- Compile is deterministic across runs.

### `evaluator` package

Tests already specified in `05-evaluator.md`. Summary:

- New does not access dependencies.
- Reload populates queries from repo.
- Reload skips broken policies, continues.
- Reload retains previous state on dependency failure.
- Evaluate with no policies returns empty.
- Evaluate collects violations from multiple policies.
- Evaluate dedupes by (policy, version, component).
- Evaluate applies overrides correctly.
- Override query failure causes Evaluate to fail.
- Concurrent Evaluate during Reload completes consistently.
- Start/Stop manage goroutines cleanly.
- Polling triggers Reload on generation change.

### `resolutions` package

Tests already specified in `06-resolutions.md`. Summary:

- FileStore loads valid directory.
- FileStore rejects missing required, invalid JSON.
- FileStore skips unknown files.
- Sanitizes dashes to underscores.
- EmbeddedStore mirrors FileStore behavior.

### `storage` package

Tests already specified in `08-storage-model.md`. Summary:

- Migrations apply to SQLite, MySQL, PostgreSQL.
- Save creates v1; subsequent saves increment.
- Save is idempotent on identical IR hash.
- Save increments policy_generation.
- Unique constraint enforces one active per policy_id.
- SaveBatch atomicity.
- List pagination via cursor.
- OverrideRepository: all invariants and lifecycle transitions.
- AuditLogger.Log and LogTx behave as documented.

### API handlers (in `api` package)

- Each endpoint returns the documented status codes.
- Validation errors include `details` array.
- Pagination cursor is stable across inserts.
- Idempotency-Key returns same response on retry.
- POST /reload calls evaluator.Reload.
- Health and ready endpoints work without auth.
- Auth middleware: missing identity returns 401.
- Auth middleware: insufficient role returns 403.

## Test data quality

- Realistic but minimal: a test input has 3-5 components, not 100.
- Cover license/version/age/crypto dimensions in a single fixture set so
  cross-domain policies have something to bite.
- Make GPL-3.0 vs Apache-2.0 the canonical incompatible pair for licensing
  tests; use it consistently to make tests readable.

## Test naming

Use Go's standard:

```
func TestCompile_LicensePolicy(t *testing.T)
func TestValidate_RejectsUnknownSubject(t *testing.T)
func TestEvaluate_AppliesChangeSeverity(t *testing.T)
```

Pattern: `Test<UnitUnderTest>_<Scenario>`.

For table-driven:

```go
func TestParseDuration(t *testing.T) {
    cases := []struct{
        name string
        in   string
        want int64
    }{
        {"5 years", "P5Y", 157788000},
        ...
    }
    for _, c := range cases {
        t.Run(c.name, func(t *testing.T) { ... })
    }
}
```

## Coverage targets

- Compiler: 90%+ line coverage (the most failure-sensitive layer).
- Evaluator: 80%+.
- Storage: 80%+ (focus on transaction correctness over getter-style lines).
- API handlers: 80%+ (focus on response shape correctness).

These are guidelines, not gates. Skip code-coverage gates in CI for the MVP;
gate on test pass and lint.

## CI matrix

The CI workflow runs:

```
go test ./... -race -count=1
golangci-lint run
```

against three DB drivers:

- SQLite (in-memory, default for unit/integration).
- PostgreSQL (via Docker compose).
- MySQL (via Docker compose).

Tests that are DB-agnostic run once. Tests that touch the DB run three times,
once per driver, gated by environment variable `TEST_DB=sqlite|postgres|mysql`.

## What NOT to test

- Don't write tests for trivial getters/setters.
- Don't write tests that assert the internal structure of generated Rego
  beyond what `mustContain` checks express; rely on golden files and the
  fact that real evaluation against a Rego runtime is the ultimate test.
- Don't write tests against external services (NVD API, etc.) in CI.
  Use recorded fixtures.
