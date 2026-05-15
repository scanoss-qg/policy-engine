package audit

// Typed detail payloads, one per event type. The storage layer serializes
// AuditEvent.Detail to detail_json; using these structs keeps the on-disk
// shapes consistent with spec/12-audit-log.md so consumers can depend on them.

// PolicyCreatedDetail is the detail for policy.created.
type PolicyCreatedDetail struct {
	Version    int    `json:"version"`
	IRHash     string `json:"irHash"`
	ChangeNote string `json:"changeNote,omitempty"`
}

// PolicyUpdatedDetail is the detail for policy.updated.
type PolicyUpdatedDetail struct {
	FromVersion    int    `json:"fromVersion"`
	ToVersion      int    `json:"toVersion"`
	IRHash         string `json:"irHash"`
	PreviousIRHash string `json:"previousIrHash"`
	ChangeNote     string `json:"changeNote,omitempty"`
}

// PolicyArchivedDetail is the detail for policy.archived.
type PolicyArchivedDetail struct {
	Version int    `json:"version"`
	Reason  string `json:"reason,omitempty"`
}

// PolicyCompileFailedDetail is the detail for policy.compile_failed.
type PolicyCompileFailedDetail struct {
	Version int    `json:"version"`
	Error   string `json:"error"`
}

// AffectedOverrideRef identifies an override touched by a policy update.
type AffectedOverrideRef struct {
	OverrideID string `json:"overrideId"`
	ProjectID  string `json:"projectId"`
}

// PolicyUpdatedWithActiveOverridesDetail is the detail for
// policy.updated_with_active_overrides.
type PolicyUpdatedWithActiveOverridesDetail struct {
	FromVersion       int                   `json:"fromVersion"`
	ToVersion         int                   `json:"toVersion"`
	AffectedOverrides []AffectedOverrideRef `json:"affectedOverrides"`
}

// OverrideCreatedDetail is the detail for override.created.
type OverrideCreatedDetail struct {
	PolicyID              string `json:"policyId"`
	ProjectID             string `json:"projectId"`
	Action                string `json:"action"`
	NewSeverity           string `json:"newSeverity,omitempty"`
	Justification         string `json:"justification"`
	ExpiresAt             string `json:"expiresAt,omitempty"`
	CreatedAgainstVersion int    `json:"createdAgainstVersion"`
}

// OverrideRevokedDetail is the detail for override.revoked.
type OverrideRevokedDetail struct {
	PolicyID  string `json:"policyId"`
	ProjectID string `json:"projectId"`
	Reason    string `json:"reason,omitempty"`
}

// OverrideExpiredDetail is the detail for override.expired.
type OverrideExpiredDetail struct {
	PolicyID  string `json:"policyId"`
	ProjectID string `json:"projectId"`
	ExpiresAt string `json:"expiresAt,omitempty"`
}

// ViolationStateDetail is the detail for violation.suppressed and
// violation.resolved.
type ViolationStateDetail struct {
	PolicyID         string `json:"policyId"`
	ComponentName    string `json:"componentName"`
	ComponentVersion string `json:"componentVersion"`
	Reason           string `json:"reason,omitempty"`
}

// ReloadStartedDetail is the detail for evaluator.reload_started.
type ReloadStartedDetail struct {
	Trigger string `json:"trigger"`
}

// ReloadCompletedDetail is the detail for evaluator.reload_completed.
type ReloadCompletedDetail struct {
	Trigger         string `json:"trigger"`
	PoliciesLoaded  int    `json:"policiesLoaded"`
	PoliciesSkipped int    `json:"policiesSkipped"`
	DurationMS      int64  `json:"durationMs"`
}

// ReloadFailedDetail is the detail for evaluator.reload_failed.
type ReloadFailedDetail struct {
	Trigger string `json:"trigger"`
	Error   string `json:"error"`
}

// EvaluationPersistedDetail is the detail for evaluation.persisted.
type EvaluationPersistedDetail struct {
	ProjectID           string `json:"projectId"`
	InputHash           string `json:"inputHash"`
	ViolationsPersisted int    `json:"violationsPersisted"`
}

// EvaluationStats is the stats block embedded in evaluation.executed.
type EvaluationStats struct {
	DurationMS    int64 `json:"durationMs"`
	PoliciesRun   int   `json:"policiesRun"`
	ViolationsOut int   `json:"violationsOut"`
}

// EvaluationExecutedDetail is the detail for evaluation.executed (opt-in).
type EvaluationExecutedDetail struct {
	ProjectID string          `json:"projectId"`
	InputHash string          `json:"inputHash"`
	Stats     EvaluationStats `json:"stats"`
}
