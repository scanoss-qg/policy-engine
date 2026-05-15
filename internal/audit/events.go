// Package audit defines the audit-event vocabulary: the closed catalog of
// event types, the entity types, and the typed detail payloads written to the
// audit_log table. See spec/12-audit-log.md.
package audit

// Event types. The catalog is closed; adding one is a contract change.
const (
	// Policy events.
	EventPolicyCreated                    = "policy.created"
	EventPolicyUpdated                    = "policy.updated"
	EventPolicyArchived                   = "policy.archived"
	EventPolicyCompileFailed              = "policy.compile_failed"
	EventPolicyUpdatedWithActiveOverrides = "policy.updated_with_active_overrides"

	// Override events.
	EventOverrideCreated = "override.created"
	EventOverrideRevoked = "override.revoked"
	EventOverrideExpired = "override.expired"

	// Violation events.
	EventViolationSuppressed = "violation.suppressed"
	EventViolationResolved   = "violation.resolved"

	// Evaluator events.
	EventEvaluatorReloadStarted   = "evaluator.reload_started"
	EventEvaluatorReloadCompleted = "evaluator.reload_completed"
	EventEvaluatorReloadFailed    = "evaluator.reload_failed"

	// Evaluation events.
	EventEvaluationPersisted = "evaluation.persisted"
	EventEvaluationExecuted  = "evaluation.executed"
)

// Entity types.
const (
	EntityPolicy     = "policy"
	EntityOverride   = "override"
	EntityViolation  = "violation"
	EntityEvaluator  = "evaluator"
	EntityEvaluation = "evaluation"
)

// validEventTypes is the single source of truth for the closed catalog.
var validEventTypes = map[string]bool{
	EventPolicyCreated:                    true,
	EventPolicyUpdated:                    true,
	EventPolicyArchived:                   true,
	EventPolicyCompileFailed:              true,
	EventPolicyUpdatedWithActiveOverrides: true,
	EventOverrideCreated:                  true,
	EventOverrideRevoked:                  true,
	EventOverrideExpired:                  true,
	EventViolationSuppressed:              true,
	EventViolationResolved:                true,
	EventEvaluatorReloadStarted:           true,
	EventEvaluatorReloadCompleted:         true,
	EventEvaluatorReloadFailed:            true,
	EventEvaluationPersisted:              true,
	EventEvaluationExecuted:               true,
}

// IsValidEventType reports whether t is in the closed event-type catalog.
func IsValidEventType(t string) bool {
	return validEventTypes[t]
}

// Reload triggers, used in the trigger field of the evaluator reload events.
const (
	TriggerStartup = "startup"
	TriggerPolling = "polling"
	TriggerAPI     = "api"
)
