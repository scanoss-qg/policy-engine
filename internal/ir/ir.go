// Package ir defines the Intermediate Representation of a policy: the
// canonical, persisted form that the compiler reads to emit Rego.
package ir

import "encoding/json"

// Severity classifies the impact of a policy violation.
type Severity string

const (
	SeverityFail Severity = "FAIL"
	SeverityWarn Severity = "WARN"
	SeverityInfo Severity = "INFO"
)

// ExprType is the discriminator for an Expression node.
type ExprType string

const (
	ExprLeaf      ExprType = "leaf"
	ExprComposite ExprType = "composite"
)

// Logic is the boolean connective of a composite Expression.
type Logic string

const (
	LogicAnd Logic = "AND"
	LogicOr  Logic = "OR"
)

// Policy is the top-level IR document.
type Policy struct {
	APIVersion string      `json:"apiVersion"`
	Kind       string      `json:"kind"`
	Metadata   Metadata    `json:"metadata"`
	Match      *Expression `json:"match"`
	Expression Expression  `json:"expression"`
	Evidence   Evidence    `json:"evidence"`
}

// Metadata carries policy identity and classification.
type Metadata struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Severity    Severity `json:"severity"`
	Scope       Scope    `json:"scope"`
	Tags        []string `json:"tags,omitempty"`
	Author      string   `json:"author,omitempty"`
	CreatedAt   string   `json:"createdAt,omitempty"`
	UpdatedAt   string   `json:"updatedAt,omitempty"`
	Version     int      `json:"version"`
}

// Scope declares whether a policy is enterprise-wide or project-specific.
type Scope struct {
	Level     string  `json:"level"`
	ProjectID *string `json:"projectId"`
}

// Expression is a recursive node: either a Leaf (subject/operator/value) or a
// Composite (logic + conditions). The Type field discriminates.
type Expression struct {
	Type ExprType `json:"type"`

	// Leaf fields.
	Subject    string `json:"subject,omitempty"`
	Operator   string `json:"operator,omitempty"`
	Value      *Value `json:"value,omitempty"`
	Resolution string `json:"resolution,omitempty"`

	// Composite fields.
	Logic      Logic        `json:"logic,omitempty"`
	Conditions []Expression `json:"conditions,omitempty"`
}

// Value is a leaf's right-hand side: exactly one of Literal or Ref is set.
type Value struct {
	Literal json.RawMessage `json:"literal,omitempty"`
	Ref     string          `json:"ref,omitempty"`
}

// IsLiteral reports whether the value carries an inline literal.
func (v *Value) IsLiteral() bool { return v != nil && len(v.Literal) > 0 }

// IsRef reports whether the value references another subject path.
func (v *Value) IsRef() bool { return v != nil && v.Ref != "" }

// Evidence lists the subject paths captured into a violation's evidence map.
type Evidence struct {
	Fields []string `json:"fields"`
}
