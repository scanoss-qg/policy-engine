package api

import "github.com/gin-gonic/gin"

// Error codes used by the handlers. The full canonical list lives in
// spec/09-rest-api.md; only the codes this implementation emits are declared
// here. Adding one is a contract change.
const (
	codePolicyNotFound    = "policy.not_found"
	codePolicyIDConflict  = "policy.id_conflict"
	codeValidationFailed  = "policy.validation_failed"
	codeVersionNotFound   = "policy.version_not_found"
	codeRuntimeError      = "evaluation.runtime_error"
	codeViolationNotFound = "violation.not_found"
	codeInvalidTransition = "violation.invalid_state_transition"
	codeOverrideNotFound  = "override.not_found"
	codeOverrideExists    = "override.already_exists"
	codeOverrideNotEnt    = "override.policy_not_enterprise"
	codeOverrideBadAction = "override.invalid_action"
	codeForbidden         = "auth.forbidden"
	codeUnavailable       = "system.unavailable"
	codeInternalError     = "system.internal_error"

	// codeIdempotencyConflict is an extension code (not in the spec's canonical
	// list) for an Idempotency-Key replayed with a different request body.
	codeIdempotencyConflict = "request.idempotency_conflict"
)

// errorBody is the exact shape of every non-2xx response.
type errorBody struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code    string       `json:"code"`
	Message string       `json:"message"`
	Details []fieldIssue `json:"details,omitempty"`
}

type fieldIssue struct {
	Field string `json:"field"`
	Issue string `json:"issue"`
}

// respondError writes a canonical error response and aborts the handler chain.
func respondError(c *gin.Context, status int, code, message string, details ...fieldIssue) {
	c.AbortWithStatusJSON(status, errorBody{Error: errorDetail{
		Code:    code,
		Message: message,
		Details: details,
	}})
}
