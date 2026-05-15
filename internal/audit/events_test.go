package audit

import (
	"encoding/json"
	"testing"
)

func TestIsValidEventType(t *testing.T) {
	declared := []string{
		EventPolicyCreated,
		EventPolicyUpdated,
		EventPolicyArchived,
		EventPolicyCompileFailed,
		EventPolicyUpdatedWithActiveOverrides,
		EventOverrideCreated,
		EventOverrideRevoked,
		EventOverrideExpired,
		EventViolationSuppressed,
		EventViolationResolved,
		EventEvaluatorReloadStarted,
		EventEvaluatorReloadCompleted,
		EventEvaluatorReloadFailed,
		EventEvaluationPersisted,
		EventEvaluationExecuted,
	}
	// The named constants and the validity map must not drift apart.
	if len(declared) != len(validEventTypes) {
		t.Fatalf("declared %d event constants but validEventTypes has %d", len(declared), len(validEventTypes))
	}
	for _, et := range declared {
		if !IsValidEventType(et) {
			t.Errorf("%q should be a valid event type", et)
		}
	}
	for _, bad := range []string{"", "policy.deleted", "evaluator.compile_failed", "foo.bar"} {
		if IsValidEventType(bad) {
			t.Errorf("%q should NOT be a valid event type", bad)
		}
	}
}

// TestDetailStructs_JSONShapes guards the on-disk detail_json field names
// against accidental drift from spec/12-audit-log.md.
func TestDetailStructs_JSONShapes(t *testing.T) {
	cases := []struct {
		name  string
		value interface{}
		keys  []string
	}{
		{"policy.created", PolicyCreatedDetail{Version: 1, IRHash: "h"}, []string{"version", "irHash"}},
		{"policy.updated", PolicyUpdatedDetail{FromVersion: 1, ToVersion: 2, IRHash: "h", PreviousIRHash: "p"},
			[]string{"fromVersion", "toVersion", "irHash", "previousIrHash"}},
		{"override.created", OverrideCreatedDetail{PolicyID: "P", ProjectID: "x", Action: "disable", Justification: "j"},
			[]string{"policyId", "projectId", "action", "justification", "createdAgainstVersion"}},
		{"evaluator.reload_completed", ReloadCompletedDetail{Trigger: "api", PoliciesLoaded: 1},
			[]string{"trigger", "policiesLoaded", "policiesSkipped", "durationMs"}},
		{"evaluation.persisted", EvaluationPersistedDetail{ProjectID: "x", InputHash: "h", ViolationsPersisted: 3},
			[]string{"projectId", "inputHash", "violationsPersisted"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, err := json.Marshal(c.value)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			var m map[string]interface{}
			if err := json.Unmarshal(b, &m); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			for _, k := range c.keys {
				if _, ok := m[k]; !ok {
					t.Errorf("detail JSON missing key %q; got %v", k, m)
				}
			}
		})
	}
}
