# Project: Policy Engine

This is a SCANOSS policy engine: a Go-based system that compiles a declarative
IR (Intermediate Representation) of policies to Rego, evaluates them against
SBOM-like inputs, and emits structured violations.

## Specification

The complete design specification lives in `spec/`. **Always read `spec/README.md`
first** to understand the structure and dependencies between documents. The spec
is the source of truth — code must conform to it, not the other way around.

## Project conventions

- Go 1.22+
- HTTP: gin
- OPA SDK: `github.com/open-policy-agent/opa/v1`
- DB: agnostic via `database/sql` (supports SQLite, MySQL, PostgreSQL)
- Migrations: `golang-migrate/migrate`
- Logging: `log/slog`
- Testing: stdlib `testing`

## Workflow

1. Read `spec/README.md` to map the system.
2. Read the spec document(s) relevant to the task.
3. Propose a plan before implementing.
4. Implement following the spec exactly. If the spec is ambiguous or incomplete,
   ask before guessing.
5. Write tests as specified in `spec/13-test-strategy.md`.
6. Never deviate from the spec without explicit approval; if you need to,
   propose a spec amendment as a separate PR.

## What NOT to do

- Don't invent endpoints, fields, or types not in the spec.
- Don't add dependencies beyond those listed in `spec/14-project-layout.md`
  unless asked.
- Don't use database-specific SQL features (JSONB, triggers, RETURNING,
  partial indexes).
- Don't implement features marked as "future" or "out of scope".

## Implementation order

Per `spec/14-project-layout.md`:

1. `internal/ir/` — types and catalogs
2. `internal/input/` — schema and adapters
3. `internal/compiler/` — IR to Rego compiler
4. `internal/resolutions/` — resolution stores
5. `internal/audit/` — event constants
6. `internal/storage/` — repositories and migrations
7. `internal/evaluator/` — runtime evaluator
8. `internal/api/` — HTTP layer
9. `cmd/policycserver/` — main binary

Tests at each step before moving to the next.
