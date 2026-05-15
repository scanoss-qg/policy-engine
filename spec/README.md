# Policy Engine — Specification

This directory contains the complete design specification for the policy engine.
It is the source of truth: code conforms to the spec, not the other way around.

## How to read this spec

Read documents in the order below. Each builds on the previous. The first three
(00–03) define the foundations; the rest can be read individually once the
foundations are clear.

| # | Document | Role |
|---|---|---|
| 00 | `00-architecture.md` | System-wide map. Read first for orientation. |
| 01 | `01-ir.md` | Intermediate Representation (IR) of policies. |
| 02 | `02-input-schema.md` | Normalized evaluation input. |
| 03 | `03-compiler.md` | IR → Rego compiler (4 stages). |
| 04 | `04-match-expression.md` | Applicability conditions for policies. |
| 05 | `05-evaluator.md` | Runtime: Evaluate, Reload, lifecycle. |
| 06 | `06-resolutions.md` | External data sources (OSADL matrix, etc.). |
| 07 | `07-violation-output.md` | Shape of emitted violations. |
| 08 | `08-storage-model.md` | DB schema (portable SQL), repository interfaces. |
| 09 | `09-rest-api.md` | HTTP API contract. |
| 10 | `10-policy-lifecycle.md` | Policy load/reload semantics. |
| 11 | `11-overrides.md` | Per-project overrides of enterprise policies. |
| 12 | `12-audit-log.md` | Audit events catalog and semantics. |
| 13 | `13-test-strategy.md` | What to test and how. |
| 14 | `14-project-layout.md` | Directory structure, modules, dependencies. |

The `examples/` subdirectory contains canonical fixtures referenced from the
spec documents.

## Scope of this spec

This spec defines the **MVP**: a complete, manageable policy engine with
override support. It explicitly excludes:

- Authoring UI (graphical, NL, plain text DSL beyond raw JSON).
- Notifications/webhooks/integration with Slack/Jira/etc.
- Metrics export to Prometheus (`Stats()` is exposed; the API server can wire it).
- Asynchronous evaluation (`POST /evaluations` job model).
- Specific authentication implementation (the spec defines the contract; the
  deployer implements the middleware).

These extensions can be added later without breaking the MVP contract.

## Non-goals

- Backward compatibility with any existing policy engine (Dependency-Track,
  FOSSology, etc.). Inspired by them but not interoperable.
- High availability beyond eventual consistency. Multi-replica is supported with
  bounded staleness (see `10-policy-lifecycle.md`).
- Sub-second reload latency. Default polling is 5s; this is configurable but
  zero-latency reload requires the M2 trigger (API-initiated), only effective
  in the same process.

## Conventions

- **JSON in spec examples** uses 2-space indentation.
- **SQL DDL** uses a portable subset (works on SQLite, MySQL, PostgreSQL).
- **Go code samples** use Go 1.22+ syntax.
- **MUST / SHOULD / MAY** follow RFC 2119 semantics where present.

## Stack

Defined and fixed for the MVP:

| Component | Choice |
|---|---|
| Language | Go 1.22+ |
| HTTP | gin |
| OPA SDK | `github.com/open-policy-agent/opa/v1` |
| DB access | `database/sql` (driver-agnostic) |
| Migrations | `golang-migrate/migrate` |
| Config | stdlib `flag` + env vars |
| Logging | `log/slog` |
| Testing | stdlib `testing` |
| JSON | stdlib `encoding/json` |

Database compatibility: SQLite, MySQL 8+, PostgreSQL 13+. No engine-specific
features (no JSONB, no triggers, no stored procedures, no RETURNING, no partial
indexes). Where these would have been convenient, the spec documents the
portable workaround.
