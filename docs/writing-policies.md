# Writing Policies

A policy is a JSON document — the **Intermediate Representation (IR)** — that
the engine compiles to Rego and evaluates against an input. This guide shows
how to author one, validate it, and publish it through the API.

> The IR is the source of truth. The compiler **rejects** any policy that does
> not conform to the catalogs described below — invalid policies never reach
> the evaluator.

## 1. Document structure

```json
{
  "apiVersion": "policy.scanoss.io/v0",
  "kind": "Policy",
  "metadata":   { },
  "match":      null,
  "expression": { },
  "evidence":   { "fields": [] }
}
```

| Field | Required | Notes |
|---|---|---|
| `apiVersion` | yes | Must be exactly `"policy.scanoss.io/v0"`. |
| `kind` | yes | Must be exactly `"Policy"`. |
| `metadata` | yes | Identity and classification — see §2. |
| `match` | yes (may be `null`) | Applicability gate — see [match-expressions.md](match-expressions.md). |
| `expression` | yes | The rule that decides when a violation fires — see §3. |
| `evidence` | yes | Which subject paths to capture into each violation — see §6. |

## 2. metadata

```json
{
  "id": "POL-LIC-001",
  "name": "Component license incompatible with project license",
  "description": "Optional longer text for UIs.",
  "severity": "FAIL",
  "scope": { "level": "enterprise", "projectId": null },
  "tags": ["license", "compliance"],
  "author": "compliance-team@example.com",
  "createdAt": "2026-05-14T10:00:00Z",
  "updatedAt": "2026-05-14T10:00:00Z",
  "version": 1
}
```

| Field | Required | Rules |
|---|---|---|
| `id` | yes | Stable identifier. Convention: `<DOMAIN>-<SUBDOMAIN>-<NNN>`. |
| `name` | yes | Short title. |
| `description` | no | Free text. |
| `severity` | yes | One of `FAIL`, `WARN`, `INFO`. |
| `scope.level` | yes | `enterprise` or `project`. |
| `scope.projectId` | conditional | Must be `null` when `level=enterprise`; must be a non-empty string when `level=project`. |
| `tags` | no | Free-form organization tags. |
| `version` | yes | Integer ≥ 1. The storage layer assigns the authoritative version on save; the value you send is informational. |

Only **enterprise**-scoped policies can be overridden per project. A
project-scoped policy is already targeted, so to change it you edit the policy.

## 3. The expression tree

`expression` is recursive. Every node is either a **leaf** or a **composite**.

### Leaf

```json
{
  "type": "leaf",
  "subject": "component.licenses",
  "operator": "ANY_INCOMPATIBLE_WITH",
  "value": { "ref": "project.licenses" },
  "resolution": "osadl-matrix"
}
```

- `subject` must be in the **Subject Catalog** (§4).
- `operator` must be in the **Operator Catalog** (§5).
- `value` is the **value envelope** (§7).
- `resolution` is required, forbidden, or optional depending on the operator.

### Composite

```json
{
  "type": "composite",
  "logic": "AND",
  "conditions": [ { /* leaf or composite */ }, { /* … */ } ]
}
```

- `logic` is `AND` or `OR`.
- `conditions` must have **at least 2** elements.
- Nesting is unbounded. The compiler normalizes the tree to Disjunctive Normal
  Form, so `A AND (B OR C)` produces two rule branches: `(A∧B)` and `(A∧C)`.
- `NOT` is not supported.

## 4. Subject Catalog

The catalog is **closed**. A subject not in this table is rejected with
`expression.…subject "<path>" is not in the catalog`.

| Path | Type |
|---|---|
| `project.licenses` | `[]string` |
| `project.licenseExpression` | `string` |
| `project.tags` | `[]string` |
| `component.name` | `string` |
| `component.version` | `string` |
| `component.purl` | `string` |
| `component.licenses` | `[]string` |
| `component.licenseExpression` | `string` |
| `component.age` | `duration` |
| `component.cryptography.algorithms` | `[]string` |
| `component.cryptography.strength` | `number` |
| `component.hashes.sha256` | `string` |
| `component.hashes.md5` | `string` |

`duration` subjects accept ISO 8601 strings (e.g. `"P5Y"`); the engine compares
them as integer seconds (year = 365.25 days, month = year/12).

You can query the live catalog at runtime: `GET /api/v1/catalogs/subjects`.

## 5. Operator Catalog

| Operator | Subject type(s) | Value type(s) | Resolution |
|---|---|---|---|
| `EQUALS` | `string`, `number` | `string`, `number` | forbidden |
| `NOT_EQUALS` | `string`, `number` | `string`, `number` | forbidden |
| `GREATER_THAN` | `number`, `duration` | `number`, `duration` | forbidden |
| `LESS_THAN` | `number`, `duration` | `number`, `duration` | forbidden |
| `IS_IN_SET` | `string`, `number` | `[]string` | optional |
| `CONTAINS_ANY` | `[]string` | `[]string` | optional |
| `ANY_INCOMPATIBLE_WITH` | `[]string` | `[]string` | required |
| `ALL_COMPATIBLE_WITH` | `[]string` | `[]string` | required |
| `MATCHES_REGEX` | `string` | `string` | forbidden |

**Resolution policy:**

- **forbidden** — the leaf must not carry a `resolution` field.
- **required** — the leaf must name a registered resolution.
- **optional** — `resolution` may be present or absent.

The subject's type **must** be in the operator's accepted subject types, and a
`value.ref`'s type **must** be in the accepted value types — both are checked
at compile time.

Query the live catalog: `GET /api/v1/catalogs/operators`.

## 6. Resolutions

A resolution is external reference data consulted by an operator. Two are
registered:

| Name | Shape | Used by |
|---|---|---|
| `osadl-matrix` | `{ "<outbound>": { "<inbound>": "Yes"\|"No"\|… } }` | `ANY_INCOMPATIBLE_WITH`, `ALL_COMPATIBLE_WITH` |
| `nist-insecure-algorithms` | `{ "algorithms": ["MD5", …] }` | `IS_IN_SET` (optional) |

`ANY_INCOMPATIBLE_WITH` triggers when `data[outbound][inbound] == "No"`. A
missing pair is **not** treated as incompatible.

The server loads resolutions from `RESOLUTIONS_DIR` (one `<name>.json` file per
resolution) or, when that is unset, from the binary's embedded defaults.
Query the live catalog: `GET /api/v1/catalogs/resolutions`.

## 7. The value envelope

A leaf's `value` is **either** a literal **or** a reference — exactly one:

```json
"value": { "literal": "Apache-2.0" }
"value": { "literal": ["MD5", "SHA1"] }
"value": { "literal": "P5Y" }
"value": { "ref": "project.licenses" }
```

- A **literal**'s JSON type must match the operator's expected value type.
- A **ref** points at another Subject Catalog path; its type must be accepted
  by the operator.
- The `value` may be **omitted** only when the operator's resolution is
  `required` or `optional` and a `resolution` is present (the resolution
  supplies the value).

## 8. evidence

```json
{ "fields": ["component.name", "component.version", "component.licenses", "project.licenses"] }
```

Each entry must be a valid Subject Catalog path. Every emitted violation
carries an `evidence` map with one key per field, populated with the value seen
at evaluation time.

> **Include the component identity.** A violation's `component` block
> (`name`, `version`, `purl`) is reconstructed from `evidence`. To get a fully
> populated component reference, list `component.name`, `component.version`,
> and `component.purl` in `evidence.fields`. Note also that a component missing
> a field listed in `evidence.fields` will not produce a violation for that
> rule, so only list fields the inputs reliably carry.

## 9. Worked example

A FAIL policy: a component whose license is incompatible with the project's
license, per the OSADL matrix.

```json
{
  "apiVersion": "policy.scanoss.io/v0",
  "kind": "Policy",
  "metadata": {
    "id": "POL-LIC-001",
    "name": "Component license incompatible with project license",
    "severity": "FAIL",
    "scope": { "level": "enterprise", "projectId": null },
    "version": 1
  },
  "match": null,
  "expression": {
    "type": "leaf",
    "subject": "component.licenses",
    "operator": "ANY_INCOMPATIBLE_WITH",
    "value": { "ref": "project.licenses" },
    "resolution": "osadl-matrix"
  },
  "evidence": {
    "fields": ["component.name", "component.version", "component.purl",
               "component.licenses", "project.licenses"]
  }
}
```

A cross-domain policy combining license, cryptography, and age lives in
`spec/examples/policy-crossed.json`.

## 10. Publishing workflow

All policy endpoints accept and return JSON. Write operations require the
`policy-author` role.

### Validate without saving

```bash
curl -X POST --data-binary @policy.json \
  http://localhost:8080/api/v1/policies/validate
# 200 → { "valid": true }
# 400 → { "error": { "code": "policy.validation_failed", "details": [ … ] } }
```

`validate` runs exactly the same checks as `create` — use it in CI.

### Create

```bash
curl -X POST --data-binary @policy.json \
  http://localhost:8080/api/v1/policies
# 201 → { "policy": { "id", "version": 1, "status": "active", "ir": { … } } }
# 409 → policy.id_conflict   (a policy with this id already exists)
```

Creating a policy triggers an evaluator reload, so the new policy is live
immediately.

### Update (new version)

```bash
curl -X PUT --data-binary @policy.json \
  http://localhost:8080/api/v1/policies/POL-LIC-001
```

`PUT` archives the previous active version and creates a new one. It is
**idempotent**: re-sending an identical IR returns the existing version
without creating a new one. If the policy has active overrides, the response
includes an `affectedOverrides` array and a
`policy.updated_with_active_overrides` audit event is written.

### Archive

```bash
curl -X POST http://localhost:8080/api/v1/policies/POL-LIC-001/archive
# 204 — there is no active version for this id until the next create/update.
```

### Inspect history

```bash
curl http://localhost:8080/api/v1/policies/POL-LIC-001/versions
curl http://localhost:8080/api/v1/policies/POL-LIC-001/versions/1
```

## 11. Common validation errors

| `code` | Cause |
|---|---|
| `policy.validation_failed` | Bad envelope, unknown subject/operator/resolution, type mismatch, resolution-policy violation, value envelope error, composite with < 2 conditions, evidence field not in catalog, `OR` inside `match`. The `details` array names the offending path. |
| `policy.id_conflict` | `POST` for an `id` that already has an active version. Use `PUT` to update. |
| `policy.compile_failed` | The IR validated but failed Rego generation. Surfaced at reload time as an audit event, not on the create call. |

Idempotency: mutating endpoints honor an optional `Idempotency-Key` header —
a retry with the same key replays the original response; a retry with the
same key but a different body returns `422`.
