package evaluator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync/atomic"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/scanoss/policy-engine/internal/input"
	"github.com/scanoss/policy-engine/internal/ir"
)

// Evaluate runs every loaded policy against the input and returns the
// resulting violations, deduplicated and override-adjusted. Per-policy runtime
// failures are collected in Result.Skipped rather than returned as an error;
// only an evaluation-level failure (currently: the override lookup) returns an
// error.
func (e *evaluator) Evaluate(ctx context.Context, in input.EvaluationInput) (EvaluationResult, error) {
	start := time.Now()

	// 1. Snapshot the prepared set under a read lock, then release it; the
	//    evaluation runs against this snapshot even if Reload swaps the map.
	e.mu.RLock()
	snapshot := e.prepared
	e.mu.RUnlock()

	// 2. Preprocess the input (derive AgeSeconds where missing).
	if err := in.Preprocess(); err != nil {
		return EvaluationResult{}, fmt.Errorf("evaluate: preprocess input: %w", err)
	}

	// 3. Compute the input hash and the Rego-shaped (JSON-generic) input.
	ih := inputHash(in)
	regoInput, err := toRegoInput(in)
	if err != nil {
		return EvaluationResult{}, fmt.Errorf("evaluate: encode input: %w", err)
	}

	// 4. Run each policy's prepared query.
	evaluatedAt := time.Now().UTC()
	var raw []Violation
	var skipped []SkippedPolicy
	for id, pp := range snapshot {
		rs, err := pp.query.Eval(ctx, rego.EvalInput(regoInput))
		if err != nil {
			e.logger.Error("evaluate: policy runtime error", "policy_id", id, "err", err)
			skipped = append(skipped, SkippedPolicy{PolicyID: id, Reason: "runtime_error", Detail: err.Error()})
			continue
		}
		vs, err := parseViolations(rs, pp.policy, in, ih, evaluatedAt)
		if err != nil {
			e.logger.Error("evaluate: malformed policy output", "policy_id", id, "err", err)
			skipped = append(skipped, SkippedPolicy{PolicyID: id, Reason: "malformed_output", Detail: err.Error()})
			continue
		}
		raw = append(raw, vs...)
	}

	// 5. Deduplicate violations from multi-branch DNF policies.
	deduped := dedupViolations(raw)

	// 6. Apply project overrides. A failure here is fatal for the evaluation:
	//    returning un-overridden severities would violate operator intent.
	overrides, err := e.overrideRepo.ListActiveForProject(ctx, in.Project.ID)
	if err != nil {
		return EvaluationResult{}, fmt.Errorf("evaluate: load overrides: %w", err)
	}
	final, disabled := applyOverrides(deduped, overrides)

	// 7. Update counters and build the result.
	atomic.AddInt64(&e.totalEvaluations, 1)
	atomic.AddInt64(&e.totalViolations, int64(len(final)))

	return EvaluationResult{
		Violations:         final,
		DisabledByOverride: disabled,
		Skipped:            skipped,
		InputHash:          ih,
		Stats: EvalStats{
			DurationMS:      time.Since(start).Milliseconds(),
			PoliciesRun:     len(snapshot) - len(skipped),
			PoliciesSkipped: len(skipped),
			ComponentsIn:    len(in.Components),
			ViolationsOut:   len(final),
		},
	}, nil
}

// toRegoInput converts the typed input to its JSON-generic form so OPA sees
// the JSON field names (project, age_seconds, ...) that the compiler emits
// paths against.
func toRegoInput(in input.EvaluationInput) (interface{}, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	var v interface{}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	return v, nil
}

// parseViolations turns a Rego result set for one policy's violations rule
// into typed Violations. The Rego violation object carries only rule metadata
// and an evidence map; the component identity is recovered from the evidence,
// which canonical policies include (component.name/version/purl).
func parseViolations(rs rego.ResultSet, p ir.Policy, in input.EvaluationInput, hash string, evaluatedAt time.Time) ([]Violation, error) {
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return nil, nil
	}
	set, ok := rs[0].Expressions[0].Value.([]interface{})
	if !ok {
		return nil, fmt.Errorf("expected violations to be a set, got %T", rs[0].Expressions[0].Value)
	}

	out := make([]Violation, 0, len(set))
	for _, item := range set {
		m, ok := item.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("violation entry is not an object: %T", item)
		}
		evidence, _ := m["evidence"].(map[string]interface{})
		ref := componentRefFromEvidence(evidence)
		comp := findComponent(in, ref)
		out = append(out, Violation{
			ID:            newViolationID(),
			PolicyID:      p.Metadata.ID,
			PolicyVersion: p.Metadata.Version,
			Severity:      p.Metadata.Severity,
			Component:     ref,
			Evidence:      rewriteEvidenceForHumans(evidence, comp, p.Evidence.Fields),
			EvaluatedAt:   evaluatedAt,
			InputHash:     hash,
		})
	}
	return out, nil
}

// componentRefFromEvidence recovers the component identity from a violation's
// evidence map. The keys are IR subject paths; name/version/purl are read when
// present.
func componentRefFromEvidence(evidence map[string]interface{}) ComponentRef {
	var ref ComponentRef
	if s, ok := evidence["component.name"].(string); ok {
		ref.Name = s
	}
	if s, ok := evidence["component.version"].(string); ok {
		ref.Version = s
	}
	if s, ok := evidence["component.purl"].(string); ok {
		ref.Purl = s
	}
	return ref
}

// findComponent locates the input component matching a ComponentRef, used to
// recover human-facing values (e.g. the ISO 8601 age) for evidence rewriting.
// It returns the zero Component when no match is found.
func findComponent(in input.EvaluationInput, ref ComponentRef) input.Component {
	for _, c := range in.Components {
		if c.Name == ref.Name && c.Version == ref.Version {
			return c
		}
	}
	return input.Component{}
}

// newViolationID returns a fresh ULID string. ULIDs are lexicographically
// ordered by time, so "recent violations" queries can sort on the ID. The
// default entropy source is monotonic, so IDs minted within the same
// millisecond still order by creation.
func newViolationID() string {
	return ulid.Make().String()
}

// inputHash returns the SHA-256 of the canonicalized JSON of the input,
// prefixed with "sha256:". Canonicalization round-trips through a generic
// value so object keys are sorted recursively, insignificant whitespace is
// dropped, and numbers take their canonical JSON form. Two equal inputs hash
// identically; any field difference changes the hash.
func inputHash(in input.EvaluationInput) string {
	raw, err := json.Marshal(in)
	if err != nil {
		return ""
	}
	var generic interface{}
	if err := json.Unmarshal(raw, &generic); err != nil {
		return ""
	}
	canonical, err := json.Marshal(generic)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// dedupViolations collapses violations that share the identity tuple
// (PolicyID, PolicyVersion, Component) — the case where a policy with multiple
// DNF branches matches the same component more than once. The first occurrence
// is kept; the result is sorted by (PolicyID, Component.Name, Component.Version)
// for stable output.
func dedupViolations(vs []Violation) []Violation {
	type key struct {
		policyID      string
		policyVersion int
		name          string
		version       string
		purl          string
	}
	seen := make(map[key]bool, len(vs))
	out := make([]Violation, 0, len(vs))
	for _, v := range vs {
		k := key{v.PolicyID, v.PolicyVersion, v.Component.Name, v.Component.Version, v.Component.Purl}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.PolicyID != b.PolicyID {
			return a.PolicyID < b.PolicyID
		}
		if a.Component.Name != b.Component.Name {
			return a.Component.Name < b.Component.Name
		}
		return a.Component.Version < b.Component.Version
	})
	return out
}

// rewriteEvidenceForHumans reverses adapter preprocessing in the evidence map
// so consumers see human-facing values. Currently it maps component.age back
// from integer seconds to the original ISO 8601 string. It is the canonical
// extension point for future transformations (timestamps, byte sizes, ...);
// the fields slice is reserved for field-specific rules those will need.
func rewriteEvidenceForHumans(raw map[string]interface{}, comp input.Component, fields []string) map[string]interface{} {
	_ = fields
	out := make(map[string]interface{}, len(raw))
	for k, v := range raw {
		if k == "component.age" {
			out[k] = comp.Age // human ISO 8601
			continue
		}
		out[k] = v
	}
	return out
}
