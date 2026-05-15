# Policy Engine

A SCANOSS policy engine: a Go service that compiles a declarative
Intermediate Representation (IR) of policies to [Rego](https://www.openpolicyagent.org/docs/latest/policy-language/),
evaluates them against SBOM-like inputs, and emits structured violations.

```
IR JSON ──▶ compiler ──▶ Rego ──▶ OPA evaluator ──▶ violations
                              ▲
                  resolutions (OSADL matrix, …)
```

- **Declarative policies.** Policies are JSON documents built from closed
  catalogs of subjects, operators, and resolutions — no embedded code.
- **Versioned and audited.** Every policy mutation is versioned and written to
  an append-only audit log.
- **Project overrides.** An enterprise policy can be down-graded or disabled
  for a single project without editing the policy itself.
- **Portable storage.** SQLite, MySQL 8+, or PostgreSQL 13+ behind the same
  `database/sql` repositories.

The complete design lives in [`spec/`](spec/) — start with `spec/README.md`.

## Documentation

| Document | Purpose |
|---|---|
| [docs/writing-policies.md](docs/writing-policies.md) | How to author, validate, and publish a policy. |
| [docs/match-expressions.md](docs/match-expressions.md) | How to scope a policy to the components/projects it applies to. |
| [docs/openapi.yaml](docs/openapi.yaml) | OpenAPI 3.0 contract for the REST API. |

## Installation

### Prerequisites

- Go 1.22 or newer.
- No CGo toolchain required — the SQLite driver is `modernc.org/sqlite`.

### Build

```bash
go build -o bin/policycserver ./cmd/policycserver
go build -o bin/policyc       ./cmd/policyc
```

A `Makefile` is provided (`make build`, `make test`, `make lint`). If `make`
cannot find `go` on its `PATH`, invoke `go build` directly as above.

## Configuration

The server is configured entirely through environment variables.

| Variable | Default | Description |
|---|---|---|
| `DB_DRIVER` | `sqlite` | `sqlite` \| `postgres` \| `mysql`. |
| `DB_DSN` | `./policyc.db` | Driver-specific DSN. `:memory:` for an ephemeral SQLite database. |
| `MIGRATIONS_DIR` | `migrations` | Directory holding the `*.up.sql` migration files. |
| `SERVER_ADDR` | `:8080` | HTTP listen address. |
| `SERVER_READ_TIMEOUT` | `30s` | HTTP read timeout. |
| `SERVER_WRITE_TIMEOUT` | `30s` | HTTP write timeout. |
| `RESOLUTIONS_DIR` | _(unset)_ | Directory of resolution `.json` files. When unset, the binary's embedded defaults are used. |
| `POLL_INTERVAL` | `5s` | How often the evaluator polls for policy changes. `0` disables polling. |
| `EXPIRE_INTERVAL` | `60s` | How often expired overrides are swept. `0` disables the loop. |
| `AUDIT_EVALUATIONS` | `false` | When `true`, every `/evaluate` call emits an `evaluation.executed` audit event. |
| `LOG_LEVEL` | `info` | `debug` \| `info` \| `warn` \| `error`. |
| `LOG_FORMAT` | `json` | `json` \| `text`. |

DSN examples:

```
DB_DRIVER=sqlite     DB_DSN=./policyc.db
DB_DRIVER=postgres   DB_DSN="postgres://user:pass@host:5432/db?sslmode=disable"
DB_DRIVER=mysql      DB_DSN="user:pass@tcp(host:3306)/db?parseTime=true"
```

## Running

The server runs database migrations on startup, performs an initial policy
reload, then serves the API:

```bash
./bin/policycserver
# or, ephemeral, on a custom port:
DB_DSN=":memory:" SERVER_ADDR=":18080" LOG_FORMAT=text ./bin/policycserver
```

`GET /api/v1/health` returns `200` once the process is up; `GET /api/v1/ready`
returns `200` only after the initial reload has completed.

## Quick start

```bash
# 1. Health check
curl localhost:8080/api/v1/health

# 2. Create a policy (the IR JSON is the request body)
curl -X POST --data-binary @testdata/policy_license.json \
  localhost:8080/api/v1/policies

# 3. Evaluate an input and persist the violations
curl -X POST 'localhost:8080/api/v1/evaluate?persist=true' -d '{
  "input": {
    "project": { "id": "proj-1", "licenses": ["GPL-2.0-only"] },
    "components": [
      { "name": "log4j-core", "version": "2.14.1",
        "purl": "pkg:maven/log4j@2.14.1", "licenses": ["Apache-2.0"] }
    ]
  }
}'

# 4. Inspect what was produced
curl localhost:8080/api/v1/violations
curl localhost:8080/api/v1/audit
curl localhost:8080/api/v1/catalogs
```

### Authentication

Authentication is intentionally a **no-op** in this build: the concrete
mechanism (JWT, mTLS, …) is the deployer's responsibility (see
`spec/09-rest-api.md`). The no-op middleware reads two optional headers so that
role-based authorization can still be exercised:

- `X-Actor` — identity recorded in the audit log (default `anonymous`).
- `X-Role` — `viewer` \| `policy-author` \| `admin` (default `admin`).

```bash
# A viewer cannot create policies:
curl -X POST -H 'X-Role: viewer' --data-binary @testdata/policy_license.json \
  localhost:8080/api/v1/policies        # → 403 auth.forbidden
```

## Testing

```bash
go test ./...              # full unit + integration suite
go test -race ./...        # with the race detector
go test ./internal/api/... # one package
```

Integration tests spin up the full stack (real repositories, real evaluator,
real `gin` router) against an in-memory SQLite database — no external services
required.

## Project layout

```
cmd/policycserver/   HTTP server binary (wires everything together)
cmd/policyc/         CLI placeholder
internal/ir/         Policy IR types and the closed catalogs
internal/input/      EvaluationInput schema and BOM adapters
internal/compiler/   IR → Rego compiler (validate, lower, emit, format)
internal/resolutions/ Reference-data stores (file + embedded)
internal/audit/      Audit event catalog and typed detail payloads
internal/storage/    database/sql repositories and migrations runner
internal/evaluator/  Runtime: load, reload, evaluate, override application
internal/api/        gin router, middlewares, handlers
migrations/          Portable SQL migrations (golang-migrate naming)
spec/                Design specification (source of truth)
testdata/            Shared fixtures
```
