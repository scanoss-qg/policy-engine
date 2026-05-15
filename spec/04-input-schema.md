# Input Schema

The normalized form of data passed to the evaluator. External formats (CycloneDX,
SPDX, SCANOSS native JSON) are mapped to this schema by adapters. Policies are
written against this schema, never against the source format directly.

## Design principles

1. **Format-independent**: this schema isolates policies from BOM format churn.
2. **Catalog-aligned**: every subject path in the IR Subject Catalog
   (`01-ir.md`) maps 1:1 to a field in this schema.
3. **Forward-compatible**: extension points (`Metadata` maps, placeholder
   `Vulnerabilities`) leave room for future dimensions without breaking changes.
4. **Adapter-preprocessed**: durations are converted to integer seconds before
   the evaluator sees the input; policies read `component.age` (the catalog
   path), but Rego operates on `component.age_seconds`.

## Top-level

```go
type EvaluationInput struct {
    Project    Project                `json:"project"`
    Components []Component            `json:"components"`
    Metadata   map[string]interface{} `json:"metadata,omitempty"` // not exposed to policies
}
```

The `EvaluationInput` becomes `input` in Rego. The `Metadata` map is an
extension point for adapter-specific data; it is NOT in the Subject Catalog
and policies cannot reference it.

## Project

```go
type Project struct {
    ID                string            `json:"id"`
    Name              string            `json:"name"`
    Licenses          []string          `json:"licenses"`           // SPDX ids; plural
    LicenseExpression string            `json:"licenseExpression"`  // opaque string
    Tags              []string          `json:"tags,omitempty"`
    Metadata          map[string]string `json:"metadata,omitempty"` // not exposed to policies
}
```

Field semantics:

- `ID`: opaque project identifier used for override lookups. The engine does
  NOT validate that the project exists in any external system.
- `Licenses`: array of SPDX identifiers. A project may legitimately declare
  multiple licenses (rare; typically one).
- `LicenseExpression`: SPDX expression as opaque string. Parsing is a future
  capability. In the MVP, treated as a string and compared with `EQUALS`
  or `MATCHES_REGEX`.
- `Tags`: free-form. Used for `match` expressions.

## Component

```go
type Component struct {
    Name              string   `json:"name"`
    Version           string   `json:"version"`
    Purl              string   `json:"purl,omitempty"`

    Licenses          []string `json:"licenses"`
    LicenseExpression string   `json:"licenseExpression,omitempty"`

    Age        string `json:"age,omitempty"`         // ISO 8601 duration, e.g. "P5Y"
    AgeSeconds int64  `json:"age_seconds,omitempty"` // preprocessed by adapter

    Hashes          map[string]string `json:"hashes,omitempty"`     // {"sha256": "...", "md5": "..."}
    Cryptography    *Cryptography     `json:"cryptography,omitempty"`
    Vulnerabilities []Vulnerability   `json:"vulnerabilities,omitempty"` // placeholder

    Metadata map[string]interface{} `json:"metadata,omitempty"` // not exposed to policies
}
```

### `Age` and `AgeSeconds`

The dual representation is required:

- `Age` carries the user-facing ISO 8601 string. The evaluator's evidence
  rewriter uses this to populate evidence fields back to the human form.
- `AgeSeconds` is what Rego compares against. The adapter sets it by parsing
  `Age` via the ISO 8601 duration parser (see `01-ir.md` for the conversion).

If an adapter sets `Age` but not `AgeSeconds`, the evaluator MUST compute
`AgeSeconds` before evaluation. If neither is set, comparisons involving
`component.age` return false (no violation).

### `Cryptography`

```go
type Cryptography struct {
    Algorithms []string `json:"algorithms,omitempty"`
    Strength   int      `json:"strength,omitempty"`
}
```

When nil, policies referencing `component.cryptography.*` return false. The
compiler's emitted Rego handles the nil/missing case via Rego's natural
short-circuit on missing keys.

### `Vulnerabilities` (placeholder)

```go
type Vulnerability struct {
    // reserved for future use; full shape will be defined when the
    // vulnerability dimension is implemented
}
```

Present in the struct as a marker. The catalog does not yet include
`component.vulnerabilities.*` subjects; policies cannot reference vulns.

## Subject path → input field mapping

This table is the canonical mapping enforced by the compiler:

| Subject path | Input field |
|---|---|
| `project.licenses` | `input.project.licenses` |
| `project.licenseExpression` | `input.project.licenseExpression` |
| `project.tags` | `input.project.tags` |
| `component.name` | `component.name` (under `some component in input.components`) |
| `component.version` | `component.version` |
| `component.purl` | `component.purl` |
| `component.licenses` | `component.licenses` |
| `component.licenseExpression` | `component.licenseExpression` |
| `component.age` | `component.age_seconds` (duration mapping) |
| `component.cryptography.algorithms` | `component.cryptography.algorithms` |
| `component.cryptography.strength` | `component.cryptography.strength` |
| `component.hashes.sha256` | `component.hashes.sha256` |
| `component.hashes.md5` | `component.hashes.md5` |

The compiler MUST emit Rego paths exactly as shown.

## Example input

```json
{
  "project": {
    "id": "proj-001",
    "name": "my-internal-service",
    "licenses": ["Apache-2.0"],
    "licenseExpression": "Apache-2.0",
    "tags": ["internal-tool", "backend"]
  },
  "components": [
    {
      "name": "log4j-core",
      "version": "2.14.1",
      "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      "licenses": ["Apache-2.0"],
      "age": "P3Y",
      "age_seconds": 94672800,
      "hashes": {
        "sha256": "abc123..."
      }
    },
    {
      "name": "some-gpl-lib",
      "version": "1.0.0",
      "licenses": ["GPL-3.0-only"],
      "age": "P6Y",
      "age_seconds": 189345600,
      "cryptography": {
        "algorithms": ["MD5", "AES"],
        "strength": 128
      }
    }
  ]
}
```

## Adapter contract

An input adapter is any code that produces an `EvaluationInput` from an
external source (CycloneDX BOM, SCANOSS scan output, etc.). The adapter MUST:

1. Populate `Licenses` (plural) from the source. If the source has only one
   license, wrap in a single-element array.
2. Populate `AgeSeconds` whenever `Age` is set, using the ISO 8601 parser.
3. Leave `Vulnerabilities` empty (or nil) — the field is reserved.
4. Use SPDX canonical identifiers for licenses where possible. If the source
   provides only license names (not IDs), the adapter MAY attempt resolution
   or leave them as-is (policies will see them as opaque strings).

The adapter does NOT validate against catalogs. Validation happens at
compile time on the policy side, not on the input side.

## Required tests

- Round-trip JSON marshalling.
- Adapter from a sample CycloneDX BOM produces a valid `EvaluationInput`.
- `AgeSeconds` is correctly derived from `Age` when missing.
- Components with empty optional sections (no Cryptography, no Hashes) do
  not crash policy evaluation.
- Multiple licenses on one component are preserved as an array.
