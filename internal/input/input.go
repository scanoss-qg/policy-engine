// Package input defines the normalized evaluation input. External BOM formats
// (CycloneDX, SPDX, SCANOSS native) are mapped to this schema by adapters;
// policies are written against this schema, never the source format.
package input

import (
	"fmt"

	"github.com/scanoss/policy-engine/internal/ir"
)

// EvaluationInput is the top-level document passed to the evaluator. It becomes
// `input` in Rego.
type EvaluationInput struct {
	Project    Project                `json:"project"`
	Components []Component            `json:"components"`
	Metadata   map[string]interface{} `json:"metadata,omitempty"` // not exposed to policies
}

// Project carries project-scoped data.
type Project struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Licenses          []string          `json:"licenses"`          // SPDX ids; plural
	LicenseExpression string            `json:"licenseExpression"` // opaque string
	Tags              []string          `json:"tags,omitempty"`
	Metadata          map[string]string `json:"metadata,omitempty"` // not exposed to policies
}

// Component carries component-scoped data.
type Component struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Purl    string `json:"purl,omitempty"`

	Licenses          []string `json:"licenses"`
	LicenseExpression string   `json:"licenseExpression,omitempty"`

	Age        string `json:"age,omitempty"`         // ISO 8601 duration, e.g. "P5Y"
	AgeSeconds int64  `json:"age_seconds,omitempty"` // preprocessed by adapter or Preprocess

	Hashes          map[string]string `json:"hashes,omitempty"` // {"sha256": "...", "md5": "..."}
	Cryptography    *Cryptography     `json:"cryptography,omitempty"`
	Vulnerabilities []Vulnerability   `json:"vulnerabilities,omitempty"` // placeholder

	Metadata map[string]interface{} `json:"metadata,omitempty"` // not exposed to policies
}

// Cryptography carries the cryptographic profile of a component. When nil,
// policies referencing component.cryptography.* return false.
type Cryptography struct {
	Algorithms []string `json:"algorithms,omitempty"`
	Strength   int      `json:"strength,omitempty"`
}

// Vulnerability is a reserved placeholder; the catalog does not yet expose
// component.vulnerabilities.* subjects.
type Vulnerability struct{}

// Preprocess fills AgeSeconds from Age for every component that has Age set but
// AgeSeconds unset. The evaluator MUST call this before evaluation so Rego sees
// the integer form. It returns an error if any Age string is not a valid ISO
// 8601 duration.
func (in *EvaluationInput) Preprocess() error {
	for i := range in.Components {
		c := &in.Components[i]
		if c.Age == "" || c.AgeSeconds != 0 {
			continue
		}
		secs, err := ir.ParseISO8601Duration(c.Age)
		if err != nil {
			return fmt.Errorf("component %q: age: %w", c.Name, err)
		}
		c.AgeSeconds = secs
	}
	return nil
}
