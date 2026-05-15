package compiler

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/scanoss/policy-engine/internal/ir"
)

// loadPolicy loads a policy fixture for tests.
func loadPolicy(t *testing.T, path string) *ir.Policy {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var p ir.Policy
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return &p
}

// --- Happy path: license policy compiles end-to-end ---------------------------

func TestCompile_LicensePolicy(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_license.json")
	rego, err := Compile(p)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	t.Logf("Generated Rego:\n%s", rego)

	mustContain(t, rego, "package policies.pol_lic_001")
	mustContain(t, rego, "import rego.v1")
	mustContain(t, rego, "some component in input.components")
	mustContain(t, rego, "some t0_a in component.licenses")
	mustContain(t, rego, "some t0_b in input.project.licenses")
	mustContain(t, rego, `data.osadl_matrix[t0_b][t0_a] == "No"`)
	mustContain(t, rego, `"rule_id": "POL-LIC-001"`)
	mustContain(t, rego, `"severity": "FAIL"`)
	mustContain(t, rego, `"component.name": component.name`)
}

// --- Happy path: cross-domain policy compiles to 2 rules (DNF expansion) -----

func TestCompile_CrossedPolicy(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_crossed.json")
	rego, err := Compile(p)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	t.Logf("Generated Rego:\n%s", rego)

	// AND (incompat, OR(crypto, age)) → DNF: (incompat, crypto) OR (incompat, age)
	// So we expect 2 rules in the same package.
	branches := strings.Count(rego, "violations contains v if {")
	if branches != 2 {
		t.Errorf("expected 2 rule branches from DNF expansion, got %d", branches)
	}

	mustContain(t, rego, "package policies.pol_mixed_001")
	// Insecure algorithm leaf:
	mustContain(t, rego, `{"DES", "MD5", "RC4", "SHA1"}`) // sorted set literal
	// Age leaf: P5Y = 5 * 31_557_600 = 157_788_000
	mustContain(t, rego, "component.age_seconds > 157788000")
}

// --- Lower: DNF expansion shape ---------------------------------------------

func TestLower_DNFExpansion(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_crossed.json")
	dnf := Lower(&p.Expression)
	if len(dnf) != 2 {
		t.Fatalf("expected 2 conjunctions in DNF, got %d", len(dnf))
	}
	for i, conj := range dnf {
		if len(conj) != 2 {
			t.Errorf("conjunction %d: expected 2 leaves, got %d", i, len(conj))
		}
	}
	// Sanity: both conjunctions share the license leaf.
	for i, conj := range dnf {
		if conj[0].Operator != "ANY_INCOMPATIBLE_WITH" {
			t.Errorf("conjunction %d: expected first leaf to be ANY_INCOMPATIBLE_WITH, got %s",
				i, conj[0].Operator)
		}
	}
	// Second leaves should differ (one crypto, one age).
	if dnf[0][1].Operator == dnf[1][1].Operator {
		t.Errorf("expected the two branches to have different second leaves; both are %s",
			dnf[0][1].Operator)
	}
}

// --- Validation: structural errors -------------------------------------------

func TestValidate_RejectsUnknownSubject(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_license.json")
	p.Expression.Subject = "component.does_not_exist"
	err := Validate(p)
	if err == nil {
		t.Fatal("expected error for unknown subject")
	}
	if !strings.Contains(err.Error(), "not in the catalog") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_RejectsUnknownOperator(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_license.json")
	p.Expression.Operator = "FOOBAR"
	err := Validate(p)
	if err == nil {
		t.Fatal("expected error for unknown operator")
	}
	if !strings.Contains(err.Error(), "not in the catalog") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_RejectsTypeMismatch(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_license.json")
	// EQUALS on a []string subject — not allowed by the operator signature.
	p.Expression.Operator = "EQUALS"
	p.Expression.Resolution = ""
	p.Expression.Value = &ir.Value{Literal: json.RawMessage(`"MIT"`)}
	err := Validate(p)
	if err == nil {
		t.Fatal("expected type mismatch error")
	}
	if !strings.Contains(err.Error(), "does not accept subject type") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_RejectsMissingResolution(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_license.json")
	p.Expression.Resolution = ""
	err := Validate(p)
	if err == nil {
		t.Fatal("expected missing-resolution error")
	}
	if !strings.Contains(err.Error(), "requires a resolution") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_RejectsForbiddenResolution(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_license.json")
	p.Expression.Operator = "GREATER_THAN"
	p.Expression.Subject = "component.age"
	p.Expression.Resolution = "osadl-matrix"
	p.Expression.Value = &ir.Value{Literal: json.RawMessage(`"P5Y"`)}
	err := Validate(p)
	if err == nil {
		t.Fatal("expected forbidden-resolution error")
	}
	if !strings.Contains(err.Error(), "must not have a resolution") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_RejectsCompositeTooShort(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_license.json")
	leaf := p.Expression
	p.Expression = ir.Expression{
		Type:       ir.ExprComposite,
		Logic:      ir.LogicAnd,
		Conditions: []ir.Expression{leaf}, // only 1 → invalid
	}
	err := Validate(p)
	if err == nil {
		t.Fatal("expected composite-too-short error")
	}
	if !strings.Contains(err.Error(), "at least 2 elements") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_RejectsInvalidEvidenceField(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_license.json")
	p.Evidence.Fields = append(p.Evidence.Fields, "component.bogus")
	err := Validate(p)
	if err == nil {
		t.Fatal("expected evidence-field error")
	}
	if !strings.Contains(err.Error(), "not in the catalog") {
		t.Errorf("unexpected error: %v", err)
	}
}

// --- Duration parsing --------------------------------------------------------

func TestParseISO8601Duration(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"P5Y", 5 * 31557600},
		{"P30D", 30 * 86400},
		{"P1Y6M", 31557600 + 6*2629800},
		{"PT12H", 12 * 3600},
	}
	for _, c := range cases {
		got, err := ir.ParseISO8601Duration(c.in)
		if err != nil {
			t.Errorf("%s: unexpected error %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: got %d, want %d", c.in, got, c.want)
		}
	}
	if _, err := ir.ParseISO8601Duration("not-a-duration"); err == nil {
		t.Error("expected error for invalid duration")
	}
}

// --- Match expression (spec 04) ----------------------------------------------

// matchTagLeaf builds a project.tags CONTAINS_ANY leaf for use as a match.
func matchTagLeaf(tag string) ir.Expression {
	return ir.Expression{
		Type:     ir.ExprLeaf,
		Subject:  "project.tags",
		Operator: "CONTAINS_ANY",
		Value:    &ir.Value{Literal: json.RawMessage(`["` + tag + `"]`)},
	}
}

func TestCompile_MatchNull_NoGuard(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_license.json")
	p.Match = nil
	rego, err := Compile(p)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if strings.Contains(rego, "match guard") {
		t.Errorf("expected no match guard for null match:\n%s", rego)
	}
	if strings.Contains(rego, "m0_") {
		t.Errorf("expected no m-prefixed vars for null match:\n%s", rego)
	}
}

func TestCompile_MatchSingleLeaf_AtTop(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_license.json")
	leaf := matchTagLeaf("production")
	p.Match = &leaf
	rego, err := Compile(p)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	mustContain(t, rego, "some m0_x in input.project.tags")
	mustContain(t, rego, `m0_x in {"production"}`)
	// The match guard must appear before the component binding.
	gi := strings.Index(rego, "m0_x in {")
	ci := strings.Index(rego, "some component in input.components")
	if gi < 0 || ci < 0 || gi > ci {
		t.Errorf("match guard must precede component binding (guard=%d, binding=%d)\n%s", gi, ci, rego)
	}
}

func TestCompile_MatchAnd_AllLeavesAtTop(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_license.json")
	p.Match = &ir.Expression{
		Type:  ir.ExprComposite,
		Logic: ir.LogicAnd,
		Conditions: []ir.Expression{
			matchTagLeaf("production"),
			{
				Type:     ir.ExprLeaf,
				Subject:  "project.licenses",
				Operator: "CONTAINS_ANY",
				Value:    &ir.Value{Literal: json.RawMessage(`["Apache-2.0"]`)},
			},
		},
	}
	rego, err := Compile(p)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	mustContain(t, rego, "some m0_x in input.project.tags")
	mustContain(t, rego, "some m1_x in input.project.licenses")
	mustContain(t, rego, `m1_x in {"Apache-2.0"}`)
}

func TestCompile_MatchOR_Rejected(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_license.json")
	p.Match = &ir.Expression{
		Type:  ir.ExprComposite,
		Logic: ir.LogicOr,
		Conditions: []ir.Expression{
			matchTagLeaf("production"),
			matchTagLeaf("staging"),
		},
	}
	_, err := Compile(p)
	if err == nil {
		t.Fatal("expected compile to fail for OR composite in match")
	}
	if !strings.Contains(err.Error(), "does not support OR composites") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestCompile_MatchVarPrefix_DistinctFromExpression(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_license.json")
	leaf := matchTagLeaf("production")
	p.Match = &leaf
	rego, err := Compile(p)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	// Match leaves use the m-prefix; expression leaves use the t-prefix.
	mustContain(t, rego, "m0_x")
	mustContain(t, rego, "t0_a") // from the ANY_INCOMPATIBLE_WITH expression leaf
	if strings.Contains(rego, "t0_x") {
		t.Errorf("expression leaf should not collide with match var roles:\n%s", rego)
	}
}

func TestCompile_MatchAppearsInEveryBranch(t *testing.T) {
	p := loadPolicy(t, "../../testdata/policy_crossed.json") // 2 DNF branches
	leaf := matchTagLeaf("production")
	p.Match = &leaf
	rego, err := Compile(p)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if got := strings.Count(rego, "some m0_x in input.project.tags"); got != 2 {
		t.Errorf("match leaf should appear in both DNF branches, got %d occurrences\n%s", got, rego)
	}
}

// --- Helpers -----------------------------------------------------------------

func mustContain(t *testing.T, s, substr string) {
	t.Helper()
	if !strings.Contains(s, substr) {
		t.Errorf("expected output to contain %q\n--- output ---\n%s\n--- end ---", substr, s)
	}
}
