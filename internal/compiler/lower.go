package compiler

import "github.com/scanoss/policy-engine/internal/ir"

// Leaf is the post-validation form of a leaf expression. It is the unit
// the emitter knows how to translate to Rego.
type Leaf struct {
	Subject    string
	Operator   string
	Value      *ir.Value
	Resolution string
}

// Conjunction is an AND of leaves. It maps to ONE rule body in Rego.
type Conjunction []Leaf

// DNF (Disjunctive Normal Form) is an OR of conjunctions. Each conjunction
// becomes its own rule with the same head; Rego unions them via the implicit
// OR between rules of the same name.
//
// Example: (A AND (B OR C)) becomes DNF{ {A,B}, {A,C} } and emits two rules.
type DNF []Conjunction

// Lower converts an arbitrary IR expression tree to DNF.
//
// Algorithm:
//
//	leaf            → DNF{ {leaf} }
//	AND(c1...cn)    → cartesian product of children's DNFs
//	OR(c1...cn)     → union of children's DNFs
//
// Complexity: at most exponential in the depth/breadth of nested ORs under
// ANDs (the cartesian product blows up). For real policies (≤30 conditions,
// shallow nesting), this is trivially fast. The Validate stage rejects
// pathological trees by depth/breadth limits if we ever need them.
func Lower(e *ir.Expression) DNF {
	if e.Type == ir.ExprLeaf {
		return DNF{Conjunction{leafFromIR(e)}}
	}
	switch e.Logic {
	case ir.LogicAnd:
		// Start with a single empty conjunction; combine with each child via
		// cartesian product.
		result := DNF{Conjunction{}}
		for i := range e.Conditions {
			child := Lower(&e.Conditions[i])
			result = cartesian(result, child)
		}
		return result
	case ir.LogicOr:
		// Union of children.
		result := DNF{}
		for i := range e.Conditions {
			child := Lower(&e.Conditions[i])
			result = append(result, child...)
		}
		return result
	}
	// Validate should have caught this.
	panic("Lower: unknown composite logic")
}

func leafFromIR(e *ir.Expression) Leaf {
	return Leaf{
		Subject:    e.Subject,
		Operator:   e.Operator,
		Value:      e.Value,
		Resolution: e.Resolution,
	}
}

// cartesian computes the cartesian-product join of two DNFs over conjunctions.
// Each result conjunction is the concatenation of one from each input.
func cartesian(a, b DNF) DNF {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	result := make(DNF, 0, len(a)*len(b))
	for _, ca := range a {
		for _, cb := range b {
			combined := make(Conjunction, 0, len(ca)+len(cb))
			combined = append(combined, ca...)
			combined = append(combined, cb...)
			result = append(result, combined)
		}
	}
	return result
}
