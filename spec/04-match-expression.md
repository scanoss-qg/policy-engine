# Match Expression

The match expression determines **when a policy applies**. It is distinct from
the policy's `expression`, which determines **when a violation fires**.

## Semantics

- If `match` is `null`, the policy applies to every component of every input.
- If `match` is non-null, it is evaluated per component:
  - If match evaluates to true, the policy applies to that component, and
    `expression` is evaluated.
  - If match evaluates to false, the policy is skipped for that component.
    No violation can be emitted from that component.

Match is **not** a way to express "the policy didn't violate". It's "the policy
didn't apply at all". This distinction matters for future features (coverage
reports, explain endpoints) and for correct mental modeling.

## Structure

Match has the same JSON structure as `expression`: it is an `Expression` tree
of leaves and composites.

```json
"match": {
  "type": "leaf",
  "subject": "project.tags",
  "operator": "CONTAINS_ANY",
  "value": { "literal": ["commercial-product"] }
}
```

```json
"match": {
  "type": "composite",
  "logic": "AND",
  "conditions": [
    {
      "type": "leaf",
      "subject": "project.tags",
      "operator": "CONTAINS_ANY",
      "value": { "literal": ["production"] }
    },
    {
      "type": "leaf",
      "subject": "project.licenses",
      "operator": "CONTAINS_ANY",
      "value": { "literal": ["Apache-2.0", "MIT"] }
    }
  ]
}
```

## Restrictions

Match has one structural restriction that `expression` does not have:

**OR composites are not allowed in match.**

Allowed:
- Leaf at the root.
- AND composite (flat or nested AND-only).

Forbidden:
- OR composite anywhere in the match tree.

Rationale: match is typically a simple conjunctive filter ("applies to
production projects with these tags"). Allowing OR would require either
DNF expansion (multiplying rule count) or Rego comprehensions (less
readable output). If a real use case requires OR in match, split into
multiple policies.

Compiler MUST reject OR composites in match with a clear error:
`"match does not support OR composites; use multiple policies instead"`.

## Subjects allowed in match

Technically, match can reference any subject in the Subject Catalog. In
practice, match is most useful with **stable** subjects:

- `project.tags`, `project.licenses` (project-scope filters).
- `component.licenses` presence (e.g., apply only to components with licenses).

Match should NOT depend on transient or computed subjects. The compiler
does not enforce this; it is a guideline.

## Compilation: match as inline guard

The match leaves are emitted at the top of EACH rule body produced by the
DNF lowering of `expression`. This means:

- If `expression` produces 2 DNF branches, the match guards appear in both.
- Match is NOT lowered (no DNF for match).
- Match composites (AND only) are flattened: each leaf becomes a line in the
  rule body, in declaration order.

### Example

IR:

```json
{
  "match": {
    "type": "composite",
    "logic": "AND",
    "conditions": [
      {
        "type": "leaf",
        "subject": "project.tags",
        "operator": "CONTAINS_ANY",
        "value": { "literal": ["production"] }
      },
      {
        "type": "leaf",
        "subject": "project.licenses",
        "operator": "CONTAINS_ANY",
        "value": { "literal": ["Apache-2.0"] }
      }
    ]
  },
  "expression": {
    "type": "leaf",
    "subject": "component.licenses",
    "operator": "ANY_INCOMPATIBLE_WITH",
    "value": { "ref": "project.licenses" },
    "resolution": "osadl-matrix"
  }
}
```

Emitted Rego:

```
package policies.pol_lic_002

import rego.v1

violations contains v if {
    # match guard
    some m0_x in input.project.tags
    m0_x in {"production"}
    some m1_x in input.project.licenses
    m1_x in {"Apache-2.0"}

    # component binding (expression needs it)
    some component in input.components

    # expression
    some t0_a in component.licenses
    some t0_b in input.project.licenses
    data.osadl_matrix[t0_b][t0_a] == "No"

    v := { ... }
}
```

Match leaves use a different variable prefix (`m<idx>_<role>`) to avoid
collision with expression leaves (`t<idx>_<role>`).

## Project-only match optimization

If all match leaves reference only project-scope subjects, the match is
evaluated once per project (not per component). The compiler MAY emit
this optimization but is not required to. Current implementation: no
optimization; match is evaluated per component. Rego's evaluator handles
the redundancy efficiently anyway (project values are loop-invariant).

## Required tests

- Match null: rule body has no guard, applies to all components.
- Match single leaf: emitted at top of rule body before component binding.
- Match AND with multiple leaves: all leaves emitted sequentially at the top.
- Match with OR composite: compile fails with the documented error message.
- Match leaf variable names use `m<idx>_<role>` prefix; expression leaves
  use `t<idx>_<role>`.
- Policy with match + multi-branch expression: match leaves appear in
  every branch.
