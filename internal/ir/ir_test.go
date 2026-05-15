package ir

import (
	"encoding/json"
	"reflect"
	"testing"
)

// --- Round-trip --------------------------------------------------------------

func TestPolicy_RoundTrip(t *testing.T) {
	projID := "proj-42"
	original := Policy{
		APIVersion: "policy.scanoss.io/v0",
		Kind:       "Policy",
		Metadata: Metadata{
			ID:       "POL-LIC-001",
			Name:     "License incompatibility",
			Severity: SeverityFail,
			Scope:    Scope{Level: "project", ProjectID: &projID},
			Tags:     []string{"license", "compliance"},
			Version:  3,
		},
		Match: &Expression{
			Type:     ExprLeaf,
			Subject:  "project.tags",
			Operator: "CONTAINS_ANY",
			Value:    &Value{Literal: json.RawMessage(`["production"]`)},
		},
		Expression: Expression{
			Type:  ExprComposite,
			Logic: LogicAnd,
			Conditions: []Expression{
				{
					Type:       ExprLeaf,
					Subject:    "component.licenses",
					Operator:   "ANY_INCOMPATIBLE_WITH",
					Value:      &Value{Ref: "project.licenses"},
					Resolution: "osadl-matrix",
				},
				{
					Type:     ExprLeaf,
					Subject:  "component.age",
					Operator: "GREATER_THAN",
					Value:    &Value{Literal: json.RawMessage(`"P5Y"`)},
				},
			},
		},
		Evidence: Evidence{Fields: []string{"component.name", "project.licenses"}},
	}

	data, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var back Policy
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if !reflect.DeepEqual(original, back) {
		t.Errorf("round-trip mismatch\n original: %+v\n back:     %+v", original, back)
	}
}

func TestPolicy_RoundTrip_NullMatch(t *testing.T) {
	const src = `{
	  "apiVersion": "policy.scanoss.io/v0",
	  "kind": "Policy",
	  "metadata": {
	    "id": "POL-X-001", "name": "x", "severity": "WARN",
	    "scope": {"level": "enterprise", "projectId": null}, "version": 1
	  },
	  "match": null,
	  "expression": {"type": "leaf", "subject": "component.name", "operator": "EQUALS", "value": {"literal": "foo"}},
	  "evidence": {"fields": ["component.name"]}
	}`
	var p Policy
	if err := json.Unmarshal([]byte(src), &p); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if p.Match != nil {
		t.Errorf("expected nil Match, got %+v", p.Match)
	}
	if p.Metadata.Scope.ProjectID != nil {
		t.Errorf("expected nil ProjectID, got %v", *p.Metadata.Scope.ProjectID)
	}
}

// --- Value envelope ----------------------------------------------------------

func TestValue_Envelope(t *testing.T) {
	cases := []struct {
		name      string
		v         *Value
		isLiteral bool
		isRef     bool
	}{
		{"literal", &Value{Literal: json.RawMessage(`"Apache-2.0"`)}, true, false},
		{"ref", &Value{Ref: "project.licenses"}, false, true},
		{"neither", &Value{}, false, false},
		{"nil", nil, false, false},
		{"both", &Value{Literal: json.RawMessage(`"x"`), Ref: "project.tags"}, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.v.IsLiteral(); got != c.isLiteral {
				t.Errorf("IsLiteral() = %v, want %v", got, c.isLiteral)
			}
			if got := c.v.IsRef(); got != c.isRef {
				t.Errorf("IsRef() = %v, want %v", got, c.isRef)
			}
		})
	}
}

// --- Catalogs ----------------------------------------------------------------

func TestAcceptsType(t *testing.T) {
	accepted := []SubjectType{TypeString, TypeNumber}
	if !AcceptsType(accepted, TypeString) {
		t.Error("expected string to be accepted")
	}
	if AcceptsType(accepted, TypeStringArray) {
		t.Error("expected []string to be rejected")
	}
	if AcceptsType(nil, TypeString) {
		t.Error("expected empty set to accept nothing")
	}
}

func TestIsProjectSubject(t *testing.T) {
	if !IsProjectSubject("project.licenses") {
		t.Error("project.licenses should be a project subject")
	}
	if IsProjectSubject("component.name") {
		t.Error("component.name should not be a project subject")
	}
}

func TestOperatorCatalog_TypesInSubjectCatalog(t *testing.T) {
	// Every type referenced by an operator signature must be a real SubjectType.
	valid := map[SubjectType]bool{
		TypeString: true, TypeStringArray: true, TypeNumber: true, TypeDuration: true,
	}
	for op, spec := range OperatorCatalog {
		for _, st := range spec.Subject {
			if !valid[st] {
				t.Errorf("operator %q: unknown subject type %q", op, st)
			}
		}
		for _, vt := range spec.ValueType {
			if !valid[vt] {
				t.Errorf("operator %q: unknown value type %q", op, vt)
			}
		}
	}
}

// --- Duration ----------------------------------------------------------------

func TestParseISO8601Duration_Basics(t *testing.T) {
	cases := []struct {
		in   string
		want int64
		ok   bool
	}{
		{"P5Y", 5 * secondsPerYear, true},
		{"P1Y6M", secondsPerYear + 6*secondsPerMonth, true},
		{"P1W", secondsPerWeek, true},
		{"PT1M", secondsPerMinute, true},
		{"PT30S", 30, true},
		{"P1DT1H1M1S", secondsPerDay + secondsPerHour + secondsPerMinute + 1, true},
		{"P", 0, false},
		{"PT", 0, false},
		{"", 0, false},
		{"5Y", 0, false},
		{"not-a-duration", 0, false},
	}
	for _, c := range cases {
		got, err := ParseISO8601Duration(c.in)
		if c.ok && err != nil {
			t.Errorf("%q: unexpected error %v", c.in, err)
			continue
		}
		if !c.ok && err == nil {
			t.Errorf("%q: expected error, got %d", c.in, got)
			continue
		}
		if c.ok && got != c.want {
			t.Errorf("%q: got %d, want %d", c.in, got, c.want)
		}
	}
}
