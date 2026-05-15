package ir

import "strings"

// SubjectType is the data type of a catalog subject. Operators are typed
// against these.
type SubjectType string

const (
	TypeString      SubjectType = "string"
	TypeStringArray SubjectType = "[]string"
	TypeNumber      SubjectType = "number"
	TypeDuration    SubjectType = "duration"
)

// ResolutionPolicy declares whether an operator requires, forbids, or merely
// allows a resolution provider.
type ResolutionPolicy string

const (
	ResolutionForbidden ResolutionPolicy = "forbidden"
	ResolutionRequired  ResolutionPolicy = "required"
	ResolutionOptional  ResolutionPolicy = "optional"
)

// OperatorSpec is the typed signature of an operator: which subject types it
// accepts, which value types it accepts, and its resolution policy. A nil
// ValueType marks a unary operator (no value).
type OperatorSpec struct {
	Subject    []SubjectType
	ValueType  []SubjectType
	Resolution ResolutionPolicy
}

// ResolutionSpec describes a registered resolution provider.
type ResolutionSpec struct {
	Name        string
	Description string
}

// SubjectCatalog is the closed set of subject paths and their types. Adding a
// subject requires updating this catalog and the input schema.
var SubjectCatalog = map[string]SubjectType{
	"project.licenses":                  TypeStringArray,
	"project.licenseExpression":         TypeString,
	"project.tags":                      TypeStringArray,
	"component.name":                    TypeString,
	"component.version":                 TypeString,
	"component.purl":                    TypeString,
	"component.licenses":                TypeStringArray,
	"component.licenseExpression":       TypeString,
	"component.age":                     TypeDuration,
	"component.cryptography.algorithms": TypeStringArray,
	"component.cryptography.strength":   TypeNumber,
	"component.hashes.sha256":           TypeString,
	"component.hashes.md5":              TypeString,
}

// OperatorCatalog is the closed set of operators and their typed signatures.
var OperatorCatalog = map[string]OperatorSpec{
	"EQUALS": {
		Subject:    []SubjectType{TypeString, TypeNumber},
		ValueType:  []SubjectType{TypeString, TypeNumber},
		Resolution: ResolutionForbidden,
	},
	"NOT_EQUALS": {
		Subject:    []SubjectType{TypeString, TypeNumber},
		ValueType:  []SubjectType{TypeString, TypeNumber},
		Resolution: ResolutionForbidden,
	},
	"GREATER_THAN": {
		Subject:    []SubjectType{TypeNumber, TypeDuration},
		ValueType:  []SubjectType{TypeNumber, TypeDuration},
		Resolution: ResolutionForbidden,
	},
	"LESS_THAN": {
		Subject:    []SubjectType{TypeNumber, TypeDuration},
		ValueType:  []SubjectType{TypeNumber, TypeDuration},
		Resolution: ResolutionForbidden,
	},
	"IS_IN_SET": {
		Subject:    []SubjectType{TypeString, TypeNumber},
		ValueType:  []SubjectType{TypeStringArray},
		Resolution: ResolutionOptional,
	},
	"CONTAINS_ANY": {
		Subject:    []SubjectType{TypeStringArray},
		ValueType:  []SubjectType{TypeStringArray},
		Resolution: ResolutionOptional,
	},
	"ANY_INCOMPATIBLE_WITH": {
		Subject:    []SubjectType{TypeStringArray},
		ValueType:  []SubjectType{TypeStringArray},
		Resolution: ResolutionRequired,
	},
	"ALL_COMPATIBLE_WITH": {
		Subject:    []SubjectType{TypeStringArray},
		ValueType:  []SubjectType{TypeStringArray},
		Resolution: ResolutionRequired,
	},
	"MATCHES_REGEX": {
		Subject:    []SubjectType{TypeString},
		ValueType:  []SubjectType{TypeString},
		Resolution: ResolutionForbidden,
	},
}

// ResolutionCatalog is the closed set of registered resolution providers.
var ResolutionCatalog = map[string]ResolutionSpec{
	"osadl-matrix": {
		Name:        "osadl-matrix",
		Description: "OSADL license compatibility matrix.",
	},
	"nist-insecure-algorithms": {
		Name:        "nist-insecure-algorithms",
		Description: "NIST-curated list of insecure cryptographic algorithms.",
	},
}

// AcceptsType reports whether t appears in the accepted set.
func AcceptsType(accepted []SubjectType, t SubjectType) bool {
	for _, a := range accepted {
		if a == t {
			return true
		}
	}
	return false
}

// IsProjectSubject reports whether a subject path is project-scoped (as
// opposed to component-scoped).
func IsProjectSubject(subject string) bool {
	return strings.HasPrefix(subject, "project.")
}
