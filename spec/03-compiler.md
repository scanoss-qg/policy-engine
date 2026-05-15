# Compiler: IR to Rego

The compiler is a pure function `Compile(policy ir.Policy) (string, error)`.
Given a validated IR policy, it produces a Rego module string ready to be
loaded into OPA's evaluator.

## Pipeline

The compiler runs four stages in order. Each stage has a single responsibility
and is independently testable.

```
   ir.Policy
        |
        v
  +--------------+
  | 1. Validate  |  Catalog checks, type-checking, structural integrity
  +------+-------+
         |
         v
  +--------------+
  | 2. Lower     |  IR expression tree to DNF (Disjunctive Normal Form)
  +------+-------+
         |
         v
  +--------------+
  | 3. Emit      |  DNF to Rego string
  +------+-------+
         |
         v
  +--------------+
  | 4. Format    |  Whitespace normalization
  +------+-------+
         |
         v
     Rego string
```

If any stage fails, the whole `Compile` returns an error. The IR policy is NOT
modified.

## Stage 1: Validate

Checks performed (in this order, returning the first error):

### Envelope
- `apiVersion` MUST be `"policy.scanoss.io/v0"`.
- `kind` MUST be `"Policy"`.

### Metadata
- `id` non-empty.
- `name` non-empty.
- `severity` is one of {`FAIL`, `WARN`, `INFO`}.
- `scope.level` is one of {`enterprise`, `project`}.
- If `level=enterprise`: `scope.projectId` MUST be null.
- If `level=project`: `scope.projectId` MUST be non-empty.
- `version` >= 1.

### Expression (recursive)

For each node:

**Leaf:**
- `subject` MUST be in the Subject Catalog. Otherwise: `"<path>.subject %q is not in the catalog"`.
- `operator` MUST be in the Operator Catalog. Otherwise: `"<path>.operator %q is not in the catalog"`.
- Subject type MUST appear in the operator's accepted subject types.
- Resolution policy:
  - If operator's resolution=`required`, leaf MUST have a non-empty `resolution`.
  - If operator's resolution=`forbidden`, leaf MUST NOT have a `resolution`.
- If `resolution` is set, it MUST be in the Resolution Catalog.
- Value envelope: exactly one of `{literal, ref}` MUST be set. Exception:
  if the operator's `resolution` is `required` or `optional` AND `resolution`
  is present in the leaf, the value MAY be absent (the resolution supplies it).
- If `value.ref` is set: the referenced path MUST be in the Subject Catalog,
  and its type MUST appear in the operator's accepted value types.
- Literal value JSON type MUST be compatible with the operator's accepted
  value type. Validation is deferred to the emitter, which fails when it
  cannot parse the literal as the expected type.

**Composite:**
- `logic` is one of {`AND`, `OR`}.
- `conditions` MUST contain at least 2 elements.
- Each child is validated recursively.

### Match expression

If `match` is non-null:
- It is validated identically to `expression`.
- Additionally, composites with `logic=OR` are rejected (`"match does not support OR composites"`).
- See `04-match-expression.md` for the full semantics.

### Evidence

- `evidence.fields` MUST be non-empty.
- Every entry MUST be a valid subject path from the Catalog.

Error messages include the path inside the IR (e.g.,
`"expression.conditions[1].operator"`) so the author can locate the problem.

## Stage 2: Lower

Lower converts the IR expression tree to **Disjunctive Normal Form (DNF)**:
a disjunction of conjunctions. Each conjunction is a list of leaves that must
all hold; the violation fires if any conjunction is satisfied.

```go
type Leaf struct {
    Subject    string
    Operator   string
    Value      *ir.Value
    Resolution string
}

type Conjunction []Leaf
type DNF []Conjunction
```

### Algorithm

```
Lower(node):
    if node is leaf:
        return DNF{ Conjunction{ leaf } }
    if node is AND:
        result = DNF{ Conjunction{} }  // one empty conjunction
        for child in node.conditions:
            childDNF = Lower(child)
            result = cartesian(result, childDNF)
        return result
    if node is OR:
        result = DNF{}
        for child in node.conditions:
            result = append(result, Lower(child)...)
        return result

cartesian(a, b):
    if a is empty: return b
    if b is empty: return a
    result = DNF{}
    for cA in a:
        for cB in b:
            result.append(cA ++ cB)
    return result
```

### Properties

- DNF is always non-empty for a valid expression (otherwise Lower panics; the
  validator should have caught it).
- The cartesian product can grow exponentially in pathological cases. For
  realistic policies (<=6 conditions, shallow nesting) the result is small.
- Lower preserves leaf order within conjunctions (predictable Rego output).

### Match is NOT lowered

The match expression is NOT subject to DNF. It is emitted as-is into the body
of each generated rule. Reason: match is typically flat AND; DNF expansion
would multiply rule count unnecessarily.

## Stage 3: Emit

Emit converts the DNF (plus metadata, evidence, optional match) into a Rego
module string.

### Module structure

```
package policies.<sanitized_id>

import rego.v1

# Optional: comment header with policy metadata.

# Branch 1/N (if multiple): from DNF lowering
violations contains v if {
    # match guard (if present)
    <match leaves>

    # component binding (if needed)
    some component in input.components

    # conjunction leaves
    <leaf 1>
    <leaf 2>
    ...

    v := {
        "rule_id": "<policy_id>",
        "rule_version": <version>,
        "severity": "<severity>",
        "evidence": {
            "<field>": <extraction>,
            ...
        }
    }
}

# Branch 2/N (if applicable): ...
```

### Package name

`policies.<sanitized_id>` where `sanitized_id` is the policy id lowercased,
with non-`[a-z0-9_]` characters replaced by `_`.

Example: `POL-LIC-001` becomes `pol_lic_001`, giving `policies.pol_lic_001`.

The compiler MUST be deterministic: two identical IRs produce identical
sanitized identifiers.

### Component binding

A conjunction needs `some component in input.components` if any of its leaves
(or the match) references a component-scope subject (a subject path starting
with `component.`) directly OR via `value.ref`.

If no leaf references components, the binding is omitted (rule operates on
project-level data only).

### Match guard

If the policy has a non-null match, the match leaves are emitted at the top
of each rule body, BEFORE the conjunction leaves. The match's leaf-emission
logic is identical to the conjunction's. Match composites are flattened in
place: an `AND` composite emits its leaves sequentially; `OR` composites are
forbidden in match.

### Leaf emission

Each leaf produces one or more Rego lines. Variable names use the pattern
`t<idx>_<role>` where `idx` is the leaf's position in the conjunction (0-indexed)
and `role` is a per-operator suffix.

| Operator | Emitted Rego |
|---|---|
| `EQUALS` | `<subject_path> == <value_expr>` |
| `NOT_EQUALS` | `<subject_path> != <value_expr>` |
| `GREATER_THAN` | `<subject_path> > <value_expr>` |
| `LESS_THAN` | `<subject_path> < <value_expr>` |
| `IS_IN_SET` | `<subject_path> in <value_expr>` |
| `CONTAINS_ANY` | `some t<idx>_x in <subject>` then `t<idx>_x in <value_expr>` |
| `ANY_INCOMPATIBLE_WITH` | three lines: `some t<idx>_a in <subject>`, `some t<idx>_b in <value>`, `data.<resolution>[t<idx>_b][t<idx>_a] == "No"` |
| `ALL_COMPATIBLE_WITH` | `count([1 | some t<idx>_a in <subject>; some t<idx>_b in <value>; data.<resolution>[t<idx>_b][t<idx>_a] == "No"]) == 0` |
| `MATCHES_REGEX` | `regex.match(<value_expr>, <subject_path>)` |

### Subject path translation

| Subject | Rego expression |
|---|---|
| `project.*` | `input.project.<tail>` |
| `component.age` | `component.age_seconds` (duration to integer seconds) |
| `component.<tail>` | `component.<tail>` (under the `some component` binding) |

### Value expression

For `{ "literal": <X> }`:

| Expected type | Emitted form |
|---|---|
| `string` | `"<X>"` (Go's `%q` formatting) |
| `number` | `<X>` (JSON form) |
| `duration` | `<seconds>` (computed from ISO 8601) |
| `[]string` | `{"a", "b", "c"}` (Rego set literal, **sorted lexically** for deterministic output) |

For `{ "ref": "<path>" }`: emit the Rego subject path for `<path>`.

### Resolution name sanitization

Resolution names in the IR use dashes (`osadl-matrix`). The compiler converts
to Rego identifiers: dashes to underscores. The emitted Rego references
`data.osadl_matrix` (not `data.osadl-matrix`, which is invalid Rego).

### Violation object

Each rule's `v` is a Rego object with this exact shape:

```
v := {
    "rule_id": "<policy_id>",      // string, the IR metadata.id
    "rule_version": <version>,     // integer, the IR metadata.version
    "severity": "<severity>",      // "FAIL" | "WARN" | "INFO"
    "evidence": {
        "<subject_path>": <extraction>,
        ...
    }
}
```

The `evidence` object has one key per entry in `evidence.fields`, in the order
declared. The extraction is the Rego subject path for that field.

For duration fields (`component.age`), the extraction is the integer
`component.age_seconds`. The evaluator's post-processing reverses this to the
human ISO 8601 form (see `07-violation-output.md`).

## Stage 4: Format

Normalizes whitespace for stable output:

- Trim trailing whitespace from each line.
- Collapse consecutive blank lines into one.
- Ensure exactly one trailing newline.

Format MUST be deterministic. Two `Compile` calls on the same IR MUST produce
byte-identical output.

The compiler does NOT shell out to `opa fmt`; it is self-contained.

## Complete worked example

IR (matches `examples/policy-license-incompat.json`). Emitted Rego:

```
package policies.pol_lic_001

import rego.v1

violations contains v if {
    some component in input.components
    some t0_a in component.licenses
    some t0_b in input.project.licenses
    data.osadl_matrix[t0_b][t0_a] == "No"
    v := {
        "rule_id": "POL-LIC-001",
        "rule_version": 1,
        "severity": "FAIL",
        "evidence": {
            "component.name": component.name,
            "component.licenses": component.licenses,
            "project.licenses": input.project.licenses
        },
    }
}
```

## Public API

```go
package compiler

// Compile turns a validated IR Policy into a Rego module string.
// Returns the first error encountered. The Rego string is empty on error.
func Compile(p *ir.Policy) (string, error)

// Validate runs only Stage 1. Useful for the API's POST /policies/validate endpoint.
func Validate(p *ir.Policy) error

// Format runs only Stage 4. Exposed for testing.
func Format(rego string) string
```

Internal types (`Leaf`, `Conjunction`, `DNF`, etc.) live in the `compiler`
package but are not exposed.

## Required tests

- Compile the canonical license policy; assert exact match against a snapshot
  of the expected Rego.
- Compile the cross-domain policy (license AND (crypto OR age)); assert
  exactly 2 rule branches and the expected leaf distribution.
- Compile with match expression; assert match guards appear at the top of
  each rule body.
- Validate rejects: unknown subject, unknown operator, type mismatch, missing
  required resolution, forbidden resolution present, composite with <2
  conditions, evidence field not in catalog, OR in match, value with both
  literal and ref set, value with neither set.
- Format: idempotent (Format(Format(s)) == Format(s)).
- Duration literal `"P5Y"` becomes the correct seconds value.
- `[]string` literal is emitted as a sorted set literal.
- Resolution name sanitization: `osadl-matrix` becomes `data.osadl_matrix`.
- Compile is deterministic: same input, byte-identical output across runs.
