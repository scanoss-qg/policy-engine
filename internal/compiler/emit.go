package compiler

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/scanoss/policy-engine/internal/ir"
)

// Emit turns a DNF (plus policy metadata + evidence) into a complete Rego module.
//
// The structure of the output is:
//
//	package policies.<sanitized_id>
//	import rego.v1
//
//	# one rule per conjunction
//	violations contains v if { ... }
//	violations contains v if { ... }
//
// Each rule binds 'some component in input.components' if any leaf in the
// conjunction references a component subject; otherwise the rule operates on
// project-level data only.
func Emit(p *ir.Policy, dnf DNF) string {
	pkg := sanitizeID(p.Metadata.ID)

	var sb strings.Builder
	fmt.Fprintf(&sb, "package policies.%s\n\n", pkg)
	sb.WriteString("import rego.v1\n\n")

	for i, conj := range dnf {
		emitRule(&sb, p, conj, i+1, len(dnf))
		sb.WriteString("\n")
	}
	return sb.String()
}

// emitRule writes one Rego rule for one conjunction. If the policy has a match
// expression, its leaves are emitted first as a guard (with the "m" variable
// prefix), before the component binding and the conjunction leaves ("t"
// prefix). The guard is repeated in every rule produced by DNF lowering.
func emitRule(sb *strings.Builder, p *ir.Policy, conj Conjunction, idx, total int) {
	if total > 1 {
		fmt.Fprintf(sb, "# Branch %d/%d (from DNF lowering)\n", idx, total)
	}
	sb.WriteString("violations contains v if {\n")

	var matchLeaves Conjunction
	if p.Match != nil {
		matchLeaves = flattenMatch(p.Match)
	}
	if len(matchLeaves) > 0 {
		sb.WriteString("\t# match guard\n")
		for i, leaf := range matchLeaves {
			for _, line := range emitLeaf(leaf, i, "m") {
				sb.WriteString("\t")
				sb.WriteString(line)
				sb.WriteString("\n")
			}
		}
	}

	if needsComponentBinding(conj) || needsComponentBinding(matchLeaves) {
		sb.WriteString("\tsome component in input.components\n")
	}
	for i, leaf := range conj {
		for _, line := range emitLeaf(leaf, i, "t") {
			sb.WriteString("\t")
			sb.WriteString(line)
			sb.WriteString("\n")
		}
	}

	sb.WriteString("\tv := ")
	sb.WriteString(emitViolationObject(p))
	sb.WriteString("\n")
	sb.WriteString("}\n")
}

// flattenMatch flattens an AND-only match expression tree into a flat list of
// leaves. Validation guarantees no OR composites appear in match, so a plain
// recursive descent suffices.
func flattenMatch(e *ir.Expression) Conjunction {
	if e == nil {
		return nil
	}
	if e.Type == ir.ExprLeaf {
		return Conjunction{leafFromIR(e)}
	}
	var out Conjunction
	for i := range e.Conditions {
		out = append(out, flattenMatch(&e.Conditions[i])...)
	}
	return out
}

// needsComponentBinding reports whether any leaf in the conjunction references
// a component.* subject (in subject path, value ref, or evidence). If so, the
// rule must bind 'some component in input.components' at the top.
func needsComponentBinding(conj Conjunction) bool {
	for _, leaf := range conj {
		if !ir.IsProjectSubject(leaf.Subject) {
			return true
		}
		if leaf.Value != nil && leaf.Value.IsRef() && !ir.IsProjectSubject(leaf.Value.Ref) {
			return true
		}
	}
	return false
}

// emitLeaf returns one or more Rego lines implementing a single leaf. leafIdx
// is the leaf's position within its conjunction (or match list); prefix is "t"
// for expression leaves and "m" for match leaves. Together they form unique,
// stable variable names (t0_a, m1_x, ...) so quantifying leaves never collide
// within a rule body.
func emitLeaf(l Leaf, leafIdx int, prefix string) []string {
	subjPath := regoPath(l.Subject, ir.SubjectCatalog[l.Subject])

	switch l.Operator {
	case "EQUALS":
		return []string{fmt.Sprintf("%s == %s", subjPath, regoValue(l.Value, ir.SubjectCatalog[l.Subject]))}
	case "NOT_EQUALS":
		return []string{fmt.Sprintf("%s != %s", subjPath, regoValue(l.Value, ir.SubjectCatalog[l.Subject]))}
	case "GREATER_THAN":
		return []string{fmt.Sprintf("%s > %s", subjPath, regoValue(l.Value, ir.SubjectCatalog[l.Subject]))}
	case "LESS_THAN":
		return []string{fmt.Sprintf("%s < %s", subjPath, regoValue(l.Value, ir.SubjectCatalog[l.Subject]))}
	case "IS_IN_SET":
		return []string{fmt.Sprintf("%s in %s", subjPath, regoValue(l.Value, ir.TypeStringArray))}
	case "CONTAINS_ANY":
		return emitContainsAny(l, subjPath, leafIdx, prefix)
	case "ANY_INCOMPATIBLE_WITH":
		return emitAnyIncompatibleWith(l, subjPath, leafIdx, prefix)
	case "ALL_COMPATIBLE_WITH":
		return emitAllCompatibleWith(l, subjPath, leafIdx, prefix)
	case "MATCHES_REGEX":
		return []string{fmt.Sprintf("regex.match(%s, %s)",
			regoValue(l.Value, ir.TypeString), subjPath)}
	}
	return []string{fmt.Sprintf("# TODO: operator %s not implemented", l.Operator)}
}

// emitContainsAny emits Rego for: some x in <subject>; x in <value>.
func emitContainsAny(l Leaf, subjPath string, idx int, prefix string) []string {
	v := fmt.Sprintf("%s%d_x", prefix, idx)
	valueExpr := regoValue(l.Value, ir.TypeStringArray)
	return []string{
		fmt.Sprintf("some %s in %s", v, subjPath),
		fmt.Sprintf("%s in %s", v, valueExpr),
	}
}

// emitAnyIncompatibleWith emits the resolution-backed pair-check.
//
//	some a in <component side>
//	some b in <project side>
//	data.<resolution>[b][a] == "No"
//
// Convention of the OSADL matrix: data[outbound][inbound] = compatibility verdict.
// Here outbound = project license, inbound = component license. "No" means incompatible.
func emitAnyIncompatibleWith(l Leaf, subjPath string, idx int, prefix string) []string {
	a := fmt.Sprintf("%s%d_a", prefix, idx)
	b := fmt.Sprintf("%s%d_b", prefix, idx)
	valExpr := regoValue(l.Value, ir.TypeStringArray)
	resolution := sanitizeID(l.Resolution)
	return []string{
		fmt.Sprintf("some %s in %s", a, subjPath),
		fmt.Sprintf("some %s in %s", b, valExpr),
		fmt.Sprintf(`data.%s[%s][%s] == "No"`, resolution, b, a),
	}
}

// emitAllCompatibleWith uses negation-of-existence: there is NO incompatible
// pair. Implemented as a comprehension count == 0 to keep it inline.
func emitAllCompatibleWith(l Leaf, subjPath string, idx int, prefix string) []string {
	a := fmt.Sprintf("%s%d_a", prefix, idx)
	b := fmt.Sprintf("%s%d_b", prefix, idx)
	valExpr := regoValue(l.Value, ir.TypeStringArray)
	resolution := sanitizeID(l.Resolution)
	return []string{
		fmt.Sprintf(
			`count([1 | some %s in %s; some %s in %s; data.%s[%s][%s] == "No"]) == 0`,
			a, subjPath, b, valExpr, resolution, b, a),
	}
}

// regoPath translates a catalog subject path into the Rego expression that
// reads it from the input. Special-case: duration subjects read from the
// adapter-preprocessed *_seconds field rather than the raw string field.
func regoPath(subject string, t ir.SubjectType) string {
	if ir.IsProjectSubject(subject) {
		// project.licenses -> input.project.licenses
		return "input." + subject
	}
	// Component subjects: drop the "component." prefix; the binding is named "component".
	// component.cryptography.algorithms -> component.cryptography.algorithms
	tail := strings.TrimPrefix(subject, "component.")
	switch t {
	case ir.TypeDuration:
		// Map "age" -> "age_seconds" (per adapter convention).
		return "component." + tail + "_seconds"
	}
	return "component." + tail
}

// regoValue renders a Value (literal or ref) as a Rego expression. The
// expected type guides how literals are emitted (durations get converted
// to numeric seconds; strings get quoted; arrays get bracketed).
func regoValue(v *ir.Value, expected ir.SubjectType) string {
	if v == nil {
		return `<MISSING>`
	}
	if v.IsRef() {
		refType := ir.SubjectCatalog[v.Ref]
		return regoPath(v.Ref, refType)
	}
	// Literal: parse JSON according to the expected type.
	switch expected {
	case ir.TypeString:
		var s string
		_ = json.Unmarshal(v.Literal, &s)
		return fmt.Sprintf("%q", s)
	case ir.TypeNumber:
		// Pass through JSON numeric form.
		return strings.TrimSpace(string(v.Literal))
	case ir.TypeDuration:
		var s string
		_ = json.Unmarshal(v.Literal, &s)
		seconds, err := ir.ParseISO8601Duration(s)
		if err != nil {
			return fmt.Sprintf("/* invalid duration %q */ 0", s)
		}
		return fmt.Sprintf("%d", seconds)
	case ir.TypeStringArray:
		var arr []string
		_ = json.Unmarshal(v.Literal, &arr)
		// Emit as a Rego set literal {"a", "b", ...}. Sorted for stable output.
		sort.Strings(arr)
		quoted := make([]string, len(arr))
		for i, s := range arr {
			quoted[i] = fmt.Sprintf("%q", s)
		}
		return "{" + strings.Join(quoted, ", ") + "}"
	}
	return fmt.Sprintf("/* unsupported literal type %s */", expected)
}

// emitViolationObject builds the v := {...} expression that each rule assigns.
func emitViolationObject(p *ir.Policy) string {
	var sb strings.Builder
	sb.WriteString("{\n")
	fmt.Fprintf(&sb, "\t\t\"rule_id\": %q,\n", p.Metadata.ID)
	fmt.Fprintf(&sb, "\t\t\"rule_version\": %d,\n", p.Metadata.Version)
	fmt.Fprintf(&sb, "\t\t\"severity\": %q,\n", string(p.Metadata.Severity))
	sb.WriteString("\t\t\"evidence\": {\n")
	for i, field := range p.Evidence.Fields {
		t := ir.SubjectCatalog[field]
		expr := regoPath(field, t)
		comma := ","
		if i == len(p.Evidence.Fields)-1 {
			comma = ""
		}
		fmt.Fprintf(&sb, "\t\t\t%q: %s%s\n", field, expr, comma)
	}
	sb.WriteString("\t\t},\n")
	sb.WriteString("\t}")
	return sb.String()
}

// sanitizeID converts an external id (e.g. "POL-LIC-001") into a Rego
// identifier (lowercase, underscores, alphanumerics only).
func sanitizeID(s string) string {
	var sb strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			sb.WriteRune(r)
		case r == '_':
			sb.WriteRune('_')
		default:
			sb.WriteRune('_')
		}
	}
	return sb.String()
}
