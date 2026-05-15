# Project Layout

Directory structure, modules, dependencies, build setup. Claude Code uses
this as the authoritative scaffolding guide.

## Directory tree

```
policy-engine/
+- cmd/
|  +- policycserver/         # main HTTP server binary
|  |  +- main.go
|  +- policyc/               # CLI for one-shot evaluations (optional MVP)
|     +- main.go
+- internal/
|  +- ir/                    # IR types and catalogs
|  |  +- ir.go
|  |  +- catalog.go
|  |  +- parse_duration.go
|  |  +- ir_test.go
|  +- input/                 # EvaluationInput schema and adapters
|  |  +- input.go
|  |  +- adapter_cyclonedx.go
|  |  +- input_test.go
|  +- compiler/              # IR -> Rego compiler
|  |  +- compiler.go
|  |  +- validate.go
|  |  +- lower.go
|  |  +- emit.go
|  |  +- compiler_test.go
|  +- evaluator/             # Runtime evaluator
|  |  +- evaluator.go
|  |  +- evaluate.go
|  |  +- reload.go
|  |  +- overrides_apply.go
|  |  +- evaluator_test.go
|  +- resolutions/           # ResolutionStore implementations
|  |  +- store.go
|  |  +- filestore.go
|  |  +- embedded.go
|  |  +- default-resolutions/
|  |  |  +- osadl-matrix.json
|  |  |  +- nist-insecure-algorithms.json
|  |  +- resolutions_test.go
|  +- storage/               # Repositories (DB-agnostic via database/sql)
|  |  +- policy_repo.go
|  |  +- violation_repo.go
|  |  +- override_repo.go
|  |  +- audit_logger.go
|  |  +- system_state_repo.go
|  |  +- types.go
|  |  +- storage_test.go
|  +- audit/                 # Audit event constants and detail structs
|  |  +- events.go
|  |  +- details.go
|  +- api/                   # HTTP layer
|     +- router.go           # gin route setup
|     +- handlers_policies.go
|     +- handlers_evaluate.go
|     +- handlers_violations.go
|     +- handlers_overrides.go
|     +- handlers_audit.go
|     +- handlers_system.go
|     +- handlers_catalogs.go
|     +- middleware_auth.go
|     +- middleware_request_id.go
|     +- errors.go
|     +- pagination.go
|     +- api_test.go
+- migrations/
|  +- 001_init.up.sql
|  +- 001_init.down.sql
+- testdata/
|  +- policies/
|  +- inputs/
|  +- resolutions/
|  +- expected/              # golden files for compiler snapshot tests
+- tests/
|  +- integration/
|  +- e2e/
+- spec/                     # this directory
+- .golangci.yml
+- Makefile
+- go.mod
+- go.sum
+- README.md
```

## Module path

```
module github.com/scanoss/policy-engine

go 1.22
```

The module path may be adjusted by the deployer, but the internal package
imports MUST follow `internal/` Go visibility (only the same module can
import them; this prevents external consumers from depending on internals
that may change).

## Required dependencies

```go
require (
    github.com/gin-gonic/gin v1.10.0
    github.com/open-policy-agent/opa v1.0.0
    github.com/golang-migrate/migrate/v4 v4.18.0
    github.com/oklog/ulid/v2 v2.1.0
    modernc.org/sqlite v1.30.0
    github.com/jackc/pgx/v5 v5.7.0
    github.com/go-sql-driver/mysql v1.8.0
)
```

Version pins are guidance; use latest stable at scaffold time.

DO NOT add:
- ORMs (gorm, sqlc, ent). The spec requires raw SQL.
- testify or other assertion libraries (use stdlib `testing`).
- viper or other config managers (use stdlib `flag` + env vars).
- zap, zerolog, or other logging libraries (use `log/slog`).
- gomock, mockery, etc. Mocks are written by hand using small interfaces.

## Makefile targets

```makefile
.PHONY: build test test-race lint migrate-up migrate-down run clean

build:
	go build -o bin/policycserver ./cmd/policycserver
	go build -o bin/policyc ./cmd/policyc

test:
	go test ./...

test-race:
	go test -race -count=1 ./...

lint:
	golangci-lint run

migrate-up:
	migrate -path migrations -database "$$DB_DSN" up

migrate-down:
	migrate -path migrations -database "$$DB_DSN" down

run: build
	./bin/policycserver

clean:
	rm -rf bin/
```

## Configuration

Configuration is read from environment variables. The server uses
`flag.Parse()` for CLI overrides where applicable.

```
# Database
DB_DRIVER=sqlite|postgres|mysql       (required)
DB_DSN=...                            (required)

# Server
SERVER_ADDR=:8080                     (default :8080)
SERVER_READ_TIMEOUT=30s               (default 30s)
SERVER_WRITE_TIMEOUT=30s              (default 30s)

# Evaluator
RESOLUTIONS_DIR=/etc/policyc/resolutions
POLL_INTERVAL=5s                      (default 5s; 0 disables)
EXPIRE_INTERVAL=60s                   (default 60s; 0 disables)
EVAL_TIMEOUT=30s                      (default 30s)

# Audit
AUDIT_EVALUATIONS=false               (default false; emits evaluation.executed when true)

# Logging
LOG_LEVEL=info                        (debug | info | warn | error)
LOG_FORMAT=json                       (json | text)
```

## Bootstrap flow

`cmd/policycserver/main.go`:

```go
func main() {
    cfg := loadConfig()
    logger := setupLogger(cfg)

    db := openDB(cfg)
    defer db.Close()

    runMigrations(db, cfg)

    auditLogger := storage.NewAuditLogger(db)
    policyRepo := storage.NewPolicyRepository(db, auditLogger)
    overrideRepo := storage.NewOverrideRepository(db, auditLogger)
    violationRepo := storage.NewViolationRepository(db, auditLogger)
    sysStateRepo := storage.NewSystemStateRepository(db)

    resStore := resolutions.NewFileStore(cfg.ResolutionsDir, requiredResolutions)

    ev, err := evaluator.New(policyRepo, resStore, overrideRepo,
        evaluator.WithLogger(logger),
        evaluator.WithPollInterval(cfg.PollInterval),
        evaluator.WithExpireInterval(cfg.ExpireInterval),
    )
    must(err)

    ctx, cancel := signal.NotifyContext(context.Background(),
        syscall.SIGINT, syscall.SIGTERM)
    defer cancel()

    must(ev.Reload(ctx))
    ev.Start(ctx)
    defer ev.Stop()

    router := api.NewRouter(api.Deps{
        Evaluator: ev,
        Policies:  policyRepo,
        Violations: violationRepo,
        Overrides: overrideRepo,
        Audit:     auditLogger,
        Logger:    logger,
    })

    srv := &http.Server{
        Addr:         cfg.ServerAddr,
        Handler:      router,
        ReadTimeout:  cfg.ReadTimeout,
        WriteTimeout: cfg.WriteTimeout,
    }

    go func() {
        if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
            logger.Error("server failed", "err", err)
            cancel()
        }
    }()

    <-ctx.Done()
    shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
    defer shutdownCancel()
    srv.Shutdown(shutdownCtx)
}
```

## Linting

`.golangci.yml`:

```yaml
run:
  timeout: 5m

linters:
  enable:
    - errcheck
    - gosimple
    - govet
    - ineffassign
    - staticcheck
    - unused
    - gofmt
    - revive
    - misspell
```

## Go conventions

- Package names: short, lowercase, no underscores.
- Exported types and functions: documented with the canonical `// Foo does X.`
  pattern, ending in a period.
- Errors: lowercase, no trailing punctuation. Wrap with `%w` for chains.
- Context as first parameter, always. Never store contexts in structs.
- Interfaces: defined in the consumer's package, not the implementer's.
  Example: `evaluator.PolicyRepository` is defined in `evaluator/` and
  implemented by `storage.policyRepo`.

## CI

GitHub Actions or equivalent. Minimum jobs:

```yaml
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - checkout
      - setup-go (1.22)
      - go test -race ./...
      - golangci-lint run

  test-postgres:
    runs-on: ubuntu-latest
    services:
      postgres: { image: postgres:15 }
    env:
      TEST_DB: postgres
    steps:
      - checkout
      - setup-go
      - go test ./internal/storage/...

  test-mysql:
    # similar with mysql:8 service
```

## What to build first

In order:

1. `internal/ir/` (no dependencies).
2. `internal/input/` (depends on ir).
3. `internal/compiler/` (depends on ir, input).
4. `internal/resolutions/` (no dependencies).
5. `internal/audit/` (no dependencies, just constants/types).
6. `internal/storage/` (depends on ir, input, audit). Includes migrations.
7. `internal/evaluator/` (depends on all of the above).
8. `internal/api/` (depends on evaluator + storage).
9. `cmd/policycserver/` (wires everything).

Tests at each step before moving to the next.
