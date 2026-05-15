// Package compiler turns a validated IR Policy into a Rego module.
package compiler

import (
	"fmt"

	"github.com/scanoss/policy-engine/internal/ir"
)

// Validate runs all static checks against the IR. It returns the first
// error encountered. Errors are user-facing and include a path describing
// where in the policy the problem is.
//
// Checks performed:
//
//   - apiVersion / kind are present and supported
//   - metadata fields are present and consistent (severity in enum, scope coherent)
//   - expression is a well-formed tree (correct discriminator, no empty composites)
//   - every subject path is in the catalog
//   - every operator is in the catalog
//   - operator's subject/value type signature matches the actual subject and value types
//   - resolution policy is respected (required/forbidden/optional)
//   - evidence fields are all valid subject paths
func Validate(p *ir.Policy) error {
	if err := validateEnvelope(p); err != nil {
		return err
	}
	if err := validateMetadata(&p.Metadata); err != nil {
		return err
	}
	if p.Match != nil {
		if err := validateMatch(p.Match, "match"); err != nil {
			return err
		}
	}
	if err := validateExpression(&p.Expression, "expression"); err != nil {
		return err
	}
	if err := validateEvidence(&p.Evidence); err != nil {
		return err
	}
	return nil
}

func validateEnvelope(p *ir.Policy) error {
	if p.APIVersion != "policy.scanoss.io/v0" {
		return fmt.Errorf("unsupported apiVersion %q (expected policy.scanoss.io/v0)", p.APIVersion)
	}
	if p.Kind != "Policy" {
		return fmt.Errorf("unsupported kind %q (expected Policy)", p.Kind)
	}
	return nil
}

func validateMetadata(m *ir.Metadata) error {
	if m.ID == "" {
		return fmt.Errorf("metadata.id is required")
	}
	if m.Name == "" {
		return fmt.Errorf("metadata.name is required")
	}
	switch m.Severity {
	case ir.SeverityFail, ir.SeverityWarn, ir.SeverityInfo:
		// ok
	default:
		return fmt.Errorf("metadata.severity must be one of FAIL/WARN/INFO, got %q", m.Severity)
	}
	switch m.Scope.Level {
	case "enterprise":
		if m.Scope.ProjectID != nil {
			return fmt.Errorf("metadata.scope.projectId must be null when level=enterprise")
		}
	case "project":
		if m.Scope.ProjectID == nil || *m.Scope.ProjectID == "" {
			return fmt.Errorf("metadata.scope.projectId is required when level=project")
		}
	default:
		return fmt.Errorf("metadata.scope.level must be enterprise or project, got %q", m.Scope.Level)
	}
	if m.Version < 1 {
		return fmt.Errorf("metadata.version must be >= 1")
	}
	return nil
}

func validateExpression(e *ir.Expression, path string) error {
	switch e.Type {
	case ir.ExprLeaf:
		return validateLeaf(e, path)
	case ir.ExprComposite:
		return validateComposite(e, path)
	default:
		return fmt.Errorf("%s.type must be 'leaf' or 'composite', got %q", path, e.Type)
	}
}

func validateLeaf(e *ir.Expression, path string) error {
	// Subject must be in catalog.
	subjType, ok := ir.SubjectCatalog[e.Subject]
	if !ok {
		return fmt.Errorf("%s.subject %q is not in the catalog", path, e.Subject)
	}

	// Operator must be in catalog.
	opSpec, ok := ir.OperatorCatalog[e.Operator]
	if !ok {
		return fmt.Errorf("%s.operator %q is not in the catalog", path, e.Operator)
	}

	// Subject type must be accepted by the operator.
	if !ir.AcceptsType(opSpec.Subject, subjType) {
		return fmt.Errorf("%s.operator %q does not accept subject type %s (subject=%s)",
			path, e.Operator, subjType, e.Subject)
	}

	// Resolution policy.
	switch opSpec.Resolution {
	case ir.ResolutionRequired:
		if e.Resolution == "" {
			return fmt.Errorf("%s.operator %q requires a resolution", path, e.Operator)
		}
	case ir.ResolutionForbidden:
		if e.Resolution != "" {
			return fmt.Errorf("%s.operator %q must not have a resolution", path, e.Operator)
		}
	case ir.ResolutionOptional:
		// either allowed
	}
	if e.Resolution != "" {
		if _, ok := ir.ResolutionCatalog[e.Resolution]; !ok {
			return fmt.Errorf("%s.resolution %q is not in the catalog", path, e.Resolution)
		}
	}

	// Value.
	if opSpec.ValueType == nil {
		if e.Value != nil {
			return fmt.Errorf("%s.operator %q is unary and must not have a value", path, e.Operator)
		}
		return nil
	}

	// For operators with a resolution that provides the value implicitly,
	// the value is allowed to be absent (the resolution supplies it).
	if e.Value == nil {
		if opSpec.Resolution == ir.ResolutionRequired || opSpec.Resolution == ir.ResolutionOptional {
			return nil
		}
		return fmt.Errorf("%s.value is required for operator %q", path, e.Operator)
	}

	if e.Value.IsLiteral() == e.Value.IsRef() {
		return fmt.Errorf("%s.value must have exactly one of {literal, ref} set", path)
	}

	if e.Value.IsRef() {
		refType, ok := ir.SubjectCatalog[e.Value.Ref]
		if !ok {
			return fmt.Errorf("%s.value.ref %q is not in the catalog", path, e.Value.Ref)
		}
		if !ir.AcceptsType(opSpec.ValueType, refType) {
			return fmt.Errorf("%s.value.ref %q has type %s, not accepted by operator %q",
				path, e.Value.Ref, refType, e.Operator)
		}
	}
	// Literal type is validated lazily by the emitter (which checks JSON shape
	// against expected SubjectType). Keeping JSON-tag-driven validation here
	// would duplicate JSON parsing.
	return nil
}

func validateComposite(e *ir.Expression, path string) error {
	switch e.Logic {
	case ir.LogicAnd, ir.LogicOr:
	default:
		return fmt.Errorf("%s.logic must be AND or OR, got %q", path, e.Logic)
	}
	if len(e.Conditions) < 2 {
		return fmt.Errorf("%s.conditions must contain at least 2 elements (got %d)",
			path, len(e.Conditions))
	}
	for i := range e.Conditions {
		childPath := fmt.Sprintf("%s.conditions[%d]", path, i)
		if err := validateExpression(&e.Conditions[i], childPath); err != nil {
			return err
		}
	}
	return nil
}

// validateMatch validates a match expression. It runs the same structural and
// catalog checks as a regular expression, plus the match-only restriction that
// OR composites are forbidden anywhere in the tree (spec 04).
func validateMatch(e *ir.Expression, path string) error {
	if err := rejectOR(e, path); err != nil {
		return err
	}
	return validateExpression(e, path)
}

// rejectOR walks an expression tree and returns an error if any composite uses
// OR logic. Match expressions must be purely conjunctive: an OR would require
// DNF expansion of the match guard, so the spec mandates splitting into
// multiple policies instead.
func rejectOR(e *ir.Expression, path string) error {
	if e.Type != ir.ExprComposite {
		return nil
	}
	if e.Logic == ir.LogicOr {
		return fmt.Errorf("%s does not support OR composites; use multiple policies instead", path)
	}
	for i := range e.Conditions {
		childPath := fmt.Sprintf("%s.conditions[%d]", path, i)
		if err := rejectOR(&e.Conditions[i], childPath); err != nil {
			return err
		}
	}
	return nil
}

func validateEvidence(ev *ir.Evidence) error {
	if len(ev.Fields) == 0 {
		return fmt.Errorf("evidence.fields must contain at least one field")
	}
	for i, f := range ev.Fields {
		if _, ok := ir.SubjectCatalog[f]; !ok {
			return fmt.Errorf("evidence.fields[%d] %q is not in the catalog", i, f)
		}
	}
	return nil
}
