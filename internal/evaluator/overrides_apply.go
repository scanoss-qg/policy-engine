package evaluator

import "time"

// OverrideAction is what an override does to a policy for a project.
type OverrideAction string

const (
	ActionChangeSeverity OverrideAction = "change_severity"
	ActionDisable        OverrideAction = "disable"
)

// OverrideState is the lifecycle state of an override.
type OverrideState string

const (
	OverrideActive  OverrideState = "active"
	OverrideExpired OverrideState = "expired"
	OverrideRevoked OverrideState = "revoked"
)

// Override modifies an enterprise policy for a single project. It is defined
// here because applyOverrides and OverrideRepository (both in this package)
// are its primary consumers; the storage layer imports this type.
type Override struct {
	ID        string
	PolicyID  string
	ProjectID string

	Action      OverrideAction
	NewSeverity *Severity // required when Action=change_severity, nil for disable

	Justification string

	CreatedBy             string
	CreatedAt             time.Time
	CreatedAgainstVersion int

	ApprovedBy string
	ApprovedAt *time.Time

	State     OverrideState
	ExpiresAt *time.Time

	RevokedBy    string
	RevokedAt    *time.Time
	RevokeReason string
}

// applyOverrides adjusts a list of violations according to the active
// overrides for a project. It is a pure function: no mutation of the inputs,
// no I/O. It returns two slices: kept (the effective, post-override
// violations) and disabled (violations dropped by a disable override, tagged
// with the override id/action so callers can show why). A change_severity
// override rewrites the severity and records the original. At most one
// override applies per policy.
func applyOverrides(violations []Violation, overrides []Override) (kept, disabled []Violation) {
	lookup := make(map[string]*Override, len(overrides))
	for i := range overrides {
		if overrides[i].State == OverrideActive {
			lookup[overrides[i].PolicyID] = &overrides[i]
		}
	}

	kept = make([]Violation, 0, len(violations))
	for _, v := range violations {
		ov, found := lookup[v.PolicyID]
		if !found {
			kept = append(kept, v)
			continue
		}
		switch ov.Action {
		case ActionDisable:
			v.OverrideID = ov.ID
			v.OverrideAction = string(ov.Action)
			disabled = append(disabled, v)
		case ActionChangeSeverity:
			origSev := v.Severity
			v.Severity = *ov.NewSeverity
			v.OriginalSeverity = &origSev
			v.OverrideID = ov.ID
			v.OverrideAction = string(ov.Action)
			kept = append(kept, v)
		default:
			// Unknown action: pass through unchanged rather than silently drop.
			kept = append(kept, v)
		}
	}
	return kept, disabled
}
