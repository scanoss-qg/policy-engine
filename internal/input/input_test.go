package input

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/scanoss/policy-engine/internal/ir"
)

// --- Round-trip --------------------------------------------------------------

func TestEvaluationInput_RoundTrip(t *testing.T) {
	original := EvaluationInput{
		Project: Project{
			ID:                "proj-001",
			Name:              "my-service",
			Licenses:          []string{"Apache-2.0"},
			LicenseExpression: "Apache-2.0",
			Tags:              []string{"backend"},
		},
		Components: []Component{
			{
				Name:     "log4j-core",
				Version:  "2.14.1",
				Purl:     "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
				Licenses: []string{"Apache-2.0", "MIT"},
				Age:      "P3Y",
				Hashes:   map[string]string{"sha256": "abc123"},
				Cryptography: &Cryptography{
					Algorithms: []string{"MD5", "AES"},
					Strength:   128,
				},
			},
		},
	}

	data, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back EvaluationInput
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !reflect.DeepEqual(original, back) {
		t.Errorf("round-trip mismatch\n original: %+v\n back:     %+v", original, back)
	}
}

// --- Preprocess: AgeSeconds derivation ---------------------------------------

func TestPreprocess_DerivesAgeSeconds(t *testing.T) {
	in := EvaluationInput{
		Components: []Component{
			{Name: "needs-derive", Age: "P5Y"},               // AgeSeconds unset -> derive
			{Name: "already-set", Age: "P1Y", AgeSeconds: 7}, // explicit -> untouched
			{Name: "no-age"}, // neither -> stays 0
		},
	}
	if err := in.Preprocess(); err != nil {
		t.Fatalf("Preprocess: %v", err)
	}

	want := int64(5 * 31557600)
	if got := in.Components[0].AgeSeconds; got != want {
		t.Errorf("derived AgeSeconds = %d, want %d", got, want)
	}
	if got := in.Components[1].AgeSeconds; got != 7 {
		t.Errorf("explicit AgeSeconds overwritten: got %d, want 7", got)
	}
	if got := in.Components[2].AgeSeconds; got != 0 {
		t.Errorf("no-age component: AgeSeconds = %d, want 0", got)
	}

	// Sanity: matches the IR parser directly.
	parsed, _ := ir.ParseISO8601Duration("P5Y")
	if parsed != want {
		t.Errorf("parser disagreement: %d vs %d", parsed, want)
	}
}

func TestPreprocess_RejectsBadDuration(t *testing.T) {
	in := EvaluationInput{
		Components: []Component{{Name: "bad", Age: "not-a-duration"}},
	}
	if err := in.Preprocess(); err == nil {
		t.Fatal("expected error for invalid duration")
	}
}

// --- Empty optional sections do not crash ------------------------------------

func TestComponent_EmptyOptionalSections(t *testing.T) {
	// A component with no Cryptography, no Hashes, no Age must round-trip and
	// preprocess without panicking.
	in := EvaluationInput{
		Components: []Component{{Name: "bare", Version: "1.0.0", Licenses: []string{"MIT"}}},
	}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back EvaluationInput
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := back.Preprocess(); err != nil {
		t.Fatalf("Preprocess on bare component: %v", err)
	}
	c := back.Components[0]
	if c.Cryptography != nil {
		t.Errorf("expected nil Cryptography, got %+v", c.Cryptography)
	}
	if c.Hashes != nil {
		t.Errorf("expected nil Hashes, got %+v", c.Hashes)
	}
}

// --- CycloneDX adapter -------------------------------------------------------

const sampleCycloneDX = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "metadata": {
    "component": {
      "bom-ref": "proj-001",
      "name": "my-internal-service",
      "licenses": [{ "license": { "id": "Apache-2.0" } }]
    }
  },
  "components": [
    {
      "type": "library",
      "name": "log4j-core",
      "version": "2.14.1",
      "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      "licenses": [
        { "license": { "id": "Apache-2.0" } },
        { "license": { "id": "MIT" } }
      ],
      "hashes": [
        { "alg": "SHA-256", "content": "fa2f8f8e" },
        { "alg": "MD5", "content": "9d1a2b3c" }
      ]
    },
    {
      "type": "library",
      "name": "gpl-lib",
      "version": "1.0.0",
      "purl": "pkg:npm/gpl-lib@1.0.0",
      "licenses": [{ "expression": "GPL-3.0-only OR MIT" }]
    }
  ]
}`

func TestFromCycloneDX(t *testing.T) {
	in, err := FromCycloneDX([]byte(sampleCycloneDX))
	if err != nil {
		t.Fatalf("FromCycloneDX: %v", err)
	}

	if in.Project.ID != "proj-001" || in.Project.Name != "my-internal-service" {
		t.Errorf("project mismatch: %+v", in.Project)
	}
	if !reflect.DeepEqual(in.Project.Licenses, []string{"Apache-2.0"}) {
		t.Errorf("project licenses = %v, want [Apache-2.0]", in.Project.Licenses)
	}
	if len(in.Components) != 2 {
		t.Fatalf("expected 2 components, got %d", len(in.Components))
	}

	// Multiple licenses preserved as an array.
	c0 := in.Components[0]
	if !reflect.DeepEqual(c0.Licenses, []string{"Apache-2.0", "MIT"}) {
		t.Errorf("component[0] licenses = %v, want [Apache-2.0 MIT]", c0.Licenses)
	}
	// Hashes normalized: "SHA-256" -> "sha256", "MD5" -> "md5".
	if c0.Hashes["sha256"] != "fa2f8f8e" || c0.Hashes["md5"] != "9d1a2b3c" {
		t.Errorf("component[0] hashes = %v", c0.Hashes)
	}

	// License expression form maps to LicenseExpression, not Licenses.
	c1 := in.Components[1]
	if c1.LicenseExpression != "GPL-3.0-only OR MIT" {
		t.Errorf("component[1] licenseExpression = %q", c1.LicenseExpression)
	}
	if len(c1.Licenses) != 0 {
		t.Errorf("component[1] licenses should be empty, got %v", c1.Licenses)
	}
	if c1.Hashes != nil {
		t.Errorf("component[1] hashes should be nil, got %v", c1.Hashes)
	}
}

func TestFromCycloneDX_RejectsWrongFormat(t *testing.T) {
	_, err := FromCycloneDX([]byte(`{"bomFormat": "SPDX"}`))
	if err == nil {
		t.Fatal("expected error for non-CycloneDX bomFormat")
	}
}
