# Choosing Where a Policy Applies

A policy rarely applies to *everything*. This guide covers the three
mechanisms the engine gives you to scope a policy, and focuses on the most
common one — the **`match` expression**.

## The three scoping mechanisms

| Mechanism | Granularity | Lives in | Decided by |
|---|---|---|---|
| `metadata.scope` | enterprise-wide vs one project | the policy | the policy author |
| `match` expression | per **component** within an input | the policy | the policy author |
| Project **override** | one policy × one project | the `overrides` table | a project owner, at runtime |

- **`scope`** answers *"is this an enterprise rule or a project-specific rule?"*
  An `enterprise` policy is considered for every project; a `project` policy
  is considered only for its `scope.projectId`.
- **`match`** answers *"of the components in this input, which ones does the
  rule even look at?"* It is evaluated per component.
- **Overrides** answer *"should this enterprise policy be softened or switched
  off for my project?"* — see [the overrides section](#overrides-vs-match)
  below.

This document is about **`match`**.

## What `match` is — and is not

`match` is the policy's **applicability gate**. It is distinct from
`expression`:

- `expression` decides **when a violation fires**.
- `match` decides **whether the policy is even consulted** for a component.

Per component in the input:

- `match` is `null` → the policy applies to every component. `expression` is
  evaluated for all of them.
- `match` evaluates **true** → the policy applies to that component;
  `expression` is evaluated.
- `match` evaluates **false** → the policy is **skipped** for that component.
  No violation can be emitted from it.

> "`match` was false" means *the policy did not apply* — not *the policy
> passed*. Keep that distinction: a component a policy never looked at is not
> the same as a component a policy cleared.

## Structure

`match` has the **same shape** as `expression` — a tree of leaves and
composites built from the same Subject and Operator catalogs (see
[writing-policies.md](writing-policies.md)).

### Single leaf

Apply the policy only to components of a project tagged `commercial-product`:

```json
"match": {
  "type": "leaf",
  "subject": "project.tags",
  "operator": "CONTAINS_ANY",
  "value": { "literal": ["commercial-product"] }
}
```

### AND composite

Apply only to production projects licensed Apache-2.0:

```json
"match": {
  "type": "composite",
  "logic": "AND",
  "conditions": [
    { "type": "leaf", "subject": "project.tags",
      "operator": "CONTAINS_ANY", "value": { "literal": ["production"] } },
    { "type": "leaf", "subject": "project.licenses",
      "operator": "CONTAINS_ANY", "value": { "literal": ["Apache-2.0"] } }
  ]
}
```

## The one restriction: no `OR` in `match`

`expression` allows `OR`; **`match` does not.** An `OR` composite anywhere in
the `match` tree is rejected at compile time:

```
match does not support OR composites; use multiple policies instead
```

Allowed in `match`: a leaf at the root, or `AND` composites (flat or nested
`AND`-only).

**Why:** `match` is a conjunctive filter — *"applies to production projects
with these tags"*. Supporting `OR` would force the compiler to either expand
the match guard into multiple rule branches (multiplying rule count) or emit
less-readable Rego comprehensions. If you genuinely need *"applies when A **or**
B"*, that is two distinct applicability domains — author **two policies**, one
matching A and one matching B.

## Which subjects to use in `match`

Technically `match` can reference any Subject Catalog path. In practice, use
**stable** subjects — properties that classify the project or component rather
than properties the policy is about:

- ✅ `project.tags`, `project.licenses` — project-scope filters.
- ✅ `component.licenses` presence — *"only components that declare a license"*.
- ⚠️ Avoid transient or computed subjects (e.g. `component.age`,
  `component.cryptography.*`). Matching on them couples *applicability* to data
  that changes scan-to-scan, which is usually a sign the condition belongs in
  `expression` instead.

The compiler does not enforce this — it is an authoring guideline.

## How `match` compiles

The `match` leaves are emitted as a **guard** at the top of every rule the
policy produces, before the component binding and the `expression` leaves.
With a multi-branch `expression` (DNF lowering), the guard appears in **every**
branch. Match leaves use an `m`-prefixed variable namespace so they never
collide with `expression` leaves (`t`-prefixed).

You do not need to think about this to author a policy — it is listed here so
the generated Rego is not surprising.

## Decision guide

| You want… | Use… |
|---|---|
| A rule for one specific project only | `scope.level = "project"` |
| An enterprise rule that only looks at *some* components | a `match` expression |
| An enterprise rule that applies "when A **or** B" | **two** policies, one per branch |
| To soften or switch off an enterprise rule for one project, at runtime, without editing the rule | a **project override** |

## Overrides vs `match`

`match` is an **authoring-time** decision baked into the policy. An
**override** is a **runtime, per-project** decision made by a project owner
and stored separately.

- `change_severity` — the policy still applies, but its violations come back
  at a different severity for that project (e.g. `FAIL` → `WARN`).
- `disable` — the policy does not apply to that project at all. Its violations
  are dropped from the response (and are *not* persisted), but can still be
  inspected with `GET /api/v1/evaluate?includeDisabled=true`.

Only **enterprise**-scoped policies can be overridden. One active override is
allowed per `(policyId, projectId)`. Overrides are created, listed, and
revoked through `/api/v1/overrides` and may carry an `expiresAt`; the evaluator
sweeps expired ones on a fixed interval.

Rule of thumb: if applicability is a **property of the rule** ("this rule is
only about components with licenses"), use `match`. If it is a **decision
about a project** ("this project accepts the risk this rule flags"), use an
override.
