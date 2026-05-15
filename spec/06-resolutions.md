# Resolutions

A **resolution** is an external data source consulted by operators that
require reference data (license compatibility matrices, lists of insecure
algorithms, etc.). This document defines how resolutions are loaded into
OPA's data store and made available to compiled policies.

## Interface

```go
package resolutions

type ResolutionStore interface {
    // Load fetches all required resolutions and returns a single map shaped
    // for ingestion into OPA's in-memory store. Keys are sanitized resolution
    // identifiers (matching what the compiler emits in Rego).
    Load(ctx context.Context) (Data, error)
}

// Data is the shape ingested by OPA's inmem store at the top level.
type Data map[string]interface{}
```

A single `Load` call returns all resolution data. The evaluator calls this
during `Reload` and mounts the result as OPA's data store.

## Naming and sanitization

Resolution identifiers in the IR use dashes: `osadl-matrix`,
`nist-insecure-algorithms`. Rego identifiers cannot contain dashes, so the
store sanitizes them to underscores when building the data map:

- `osadl-matrix` becomes `data["osadl_matrix"]`
- `nist-insecure-algorithms` becomes `data["nist_insecure_algorithms"]`

The compiler performs the same sanitization when emitting Rego paths
(`data.osadl_matrix[...][...]`). The two sides MUST agree.

## On-disk format (FileStore)

Each resolution lives in its own JSON file, named with dashes:

```
/etc/policyc/resolutions/
+- osadl-matrix.json
+- nist-insecure-algorithms.json
```

The directory path is configurable.

### osadl-matrix.json

Schema: outer object keyed by **outbound** license (the project's license);
inner object keyed by **inbound** license (the component's license); value
is the compatibility verdict.

```json
{
  "Apache-2.0": {
    "MIT": "Yes",
    "BSD-3-Clause": "Yes",
    "GPL-2.0-only": "No",
    "GPL-3.0-only": "Yes"
  },
  "MIT": {
    "Apache-2.0": "Yes",
    "GPL-3.0-only": "Yes"
  }
}
```

Values are: `"Yes"`, `"No"`, `"Check dependency"`, `"Unknown"`, `"Same"`,
or absent. The `ANY_INCOMPATIBLE_WITH` operator checks for `"No"`. Other
values do NOT trigger a violation.

If a license pair is absent from the matrix, the operator does not trigger.
This is deliberate: missing data is not assumed incompatible.

### nist-insecure-algorithms.json

```json
{
  "algorithms": ["MD5", "SHA1", "DES", "RC4", "MD4"]
}
```

A flat list. The compiler operator `IS_IN_SET` with this resolution checks
membership in the `algorithms` list.

## Required vs optional resolutions

A resolution is **required** if it appears in the Resolution Catalog
(`01-ir.md`). All catalog entries are required.

The FileStore is constructed with the list of required resolutions:

```go
required := []string{"osadl-matrix", "nist-insecure-algorithms"}
store := resolutions.NewFileStore("/etc/policyc/resolutions", required)
```

`Load()` validates all required resolutions are present:

- **At startup**: if any required resolution is missing or unparseable,
  `Load` returns an error and the system fails to start.
- **At reload**: if any required resolution is missing or unparseable,
  `Load` returns an error and the evaluator keeps the previous data.

Unknown files in the directory (resolutions not in the catalog) are
logged at WARN level and skipped.

## Implementations

### FileStore

```go
type FileStore struct {
    dir                 string
    requiredResolutions []string
}

func NewFileStore(dir string, required []string) *FileStore
```

Reads each `.json` file in `dir`, parses it, and assembles the `Data` map
using sanitized names as keys. Returns an error if any required resolution
fails to load.

### EmbeddedStore

```go
//go:embed default-resolutions/*.json
var defaultResolutions embed.FS

func NewEmbeddedStore(required []string) *EmbeddedStore
```

Same semantics as FileStore but reads from an embedded filesystem. Used for:
- CLI tools distributed as single binaries.
- Tests and local development.
- Bootstrap defaults that can be overridden by FileStore in production.

The embed path is `default-resolutions/` relative to the package.

### HTTPStore (deferred, not in MVP)

For deployments where resolutions are served by another service.
Out of scope for the MVP; mentioned here as a future extension point.

## Schema validation

The store performs only **structural** validation: each file MUST be valid
JSON. The internal schema of each resolution is the responsibility of the
operator that consumes it.

For example, if `osadl-matrix.json` contains a value `"Maybe"` instead of
the documented set (`"Yes"`, `"No"`, ...), the file loads successfully, but
the `ANY_INCOMPATIBLE_WITH` operator never matches (it looks for `"No"` only).
This is a soft failure visible in testing, not a startup error.

## Refresh semantics

`Load` is called by the evaluator during `Reload`. There is no
file-watcher, no signal handler, no periodic refresh in the resolutions
package itself. To pick up changes to resolution files, the operator
triggers a reload via:

- `POST /api/v1/reload` (manual).
- The polling loop (if `policy_generation` changed in `system_state`).
- A SIGHUP handler if the deployer wires one up.

Resolution file changes alone do NOT trigger a reload. To force a reload
after editing resolution files, the operator must hit `/reload` or wait
for a policy change to trigger the polling loop.

For deployments that frequently edit resolutions, consider hashing the
resolution files and treating a change as if `policy_generation` had
incremented. This is a deployment-level decision, not in the MVP.

## Required tests

- FileStore loads a valid directory with two resolutions; returns expected `Data` shape.
- FileStore returns error when a required resolution is missing.
- FileStore returns error when a file is unparseable JSON.
- FileStore skips and logs unknown files in the directory.
- FileStore sanitizes dashes to underscores in keys.
- EmbeddedStore loads from `default-resolutions/` and returns the same `Data` shape.
- Both stores can coexist (one used as default, the other as override).
- Calling `Load` twice returns equivalent data (idempotent).
