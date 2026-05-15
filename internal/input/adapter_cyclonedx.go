package input

import (
	"encoding/json"
	"fmt"
	"strings"
)

// CycloneDX BOM subset. Only the fields the adapter maps are modeled; unknown
// fields are ignored by encoding/json.
type cdxBOM struct {
	BOMFormat  string         `json:"bomFormat"`
	Metadata   *cdxMetadata   `json:"metadata"`
	Components []cdxComponent `json:"components"`
}

type cdxMetadata struct {
	Component *cdxComponent `json:"component"`
}

type cdxComponent struct {
	BOMRef   string       `json:"bom-ref"`
	Name     string       `json:"name"`
	Version  string       `json:"version"`
	Purl     string       `json:"purl"`
	Licenses []cdxLicense `json:"licenses"`
	Hashes   []cdxHash    `json:"hashes"`
}

// cdxLicense is the CycloneDX license-choice: either an SPDX license object or
// a raw SPDX expression.
type cdxLicense struct {
	License    *cdxLicenseObj `json:"license"`
	Expression string         `json:"expression"`
}

type cdxLicenseObj struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

// FromCycloneDX maps a CycloneDX BOM (JSON bytes) to an EvaluationInput. It
// handles the common subset: project metadata, component identity, licenses,
// and hashes. It does not validate against catalogs — validation happens on
// the policy side at compile time.
func FromCycloneDX(data []byte) (EvaluationInput, error) {
	var bom cdxBOM
	if err := json.Unmarshal(data, &bom); err != nil {
		return EvaluationInput{}, fmt.Errorf("cyclonedx: parse: %w", err)
	}
	if bom.BOMFormat != "" && bom.BOMFormat != "CycloneDX" {
		return EvaluationInput{}, fmt.Errorf("cyclonedx: unexpected bomFormat %q", bom.BOMFormat)
	}

	var in EvaluationInput
	if bom.Metadata != nil && bom.Metadata.Component != nil {
		mc := bom.Metadata.Component
		licenses, expr := splitLicenses(mc.Licenses)
		in.Project = Project{
			ID:                mc.BOMRef,
			Name:              mc.Name,
			Licenses:          licenses,
			LicenseExpression: expr,
		}
	}

	in.Components = make([]Component, 0, len(bom.Components))
	for _, c := range bom.Components {
		licenses, expr := splitLicenses(c.Licenses)
		in.Components = append(in.Components, Component{
			Name:              c.Name,
			Version:           c.Version,
			Purl:              c.Purl,
			Licenses:          licenses,
			LicenseExpression: expr,
			Hashes:            mapHashes(c.Hashes),
		})
	}
	return in, nil
}

// splitLicenses separates the CycloneDX license-choice list into SPDX ids (or
// names when no id is present) and a single SPDX expression, if any.
func splitLicenses(in []cdxLicense) (ids []string, expression string) {
	for _, l := range in {
		switch {
		case l.Expression != "":
			if expression == "" {
				expression = l.Expression
			}
		case l.License != nil && l.License.ID != "":
			ids = append(ids, l.License.ID)
		case l.License != nil && l.License.Name != "":
			ids = append(ids, l.License.Name)
		}
	}
	return ids, expression
}

// mapHashes converts CycloneDX hash entries to the input schema's
// {"sha256": ..., "md5": ...} map. Algorithm names are normalized to lowercase
// with dashes removed (e.g. "SHA-256" -> "sha256"). Returns nil when empty.
func mapHashes(in []cdxHash) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for _, h := range in {
		if h.Alg == "" || h.Content == "" {
			continue
		}
		key := strings.ReplaceAll(strings.ToLower(h.Alg), "-", "")
		out[key] = h.Content
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
