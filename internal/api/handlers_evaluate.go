package api

import (
	"github.com/gin-gonic/gin"

	"github.com/scanoss/policy-engine/internal/audit"
	"github.com/scanoss/policy-engine/internal/evaluator"
	"github.com/scanoss/policy-engine/internal/input"
	"github.com/scanoss/policy-engine/internal/storage"
)

type evaluateRequest struct {
	Input   input.EvaluationInput `json:"input"`
	Options evaluateOptions       `json:"options"`
}

type evaluateOptions struct {
	IncludeSkipped   bool `json:"includeSkipped"`
	ComputeInputHash bool `json:"computeInputHash"`
	IncludeDisabled  bool `json:"includeDisabled"`
}

func (s *server) evaluate(c *gin.Context) {
	var req evaluateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, 400, codeValidationFailed, "invalid request body: "+err.Error())
		return
	}
	ctx := c.Request.Context()

	result, err := s.deps.Evaluator.Evaluate(ctx, req.Input)
	if err != nil {
		respondError(c, 400, codeRuntimeError, "evaluation failed: "+err.Error())
		return
	}

	if c.Query("persist") == "true" {
		// Only effective violations are persisted; disabled-by-override
		// violations are never written (spec 11).
		if err := s.deps.Violations.SaveBatch(ctx, result.Violations, req.Input.Project.ID); err != nil {
			respondError(c, 500, codeInternalError, "persisting violations failed: "+err.Error())
			return
		}
		_ = s.deps.AuditLog.Log(ctx, storage.AuditEvent{
			EventType:  audit.EventEvaluationPersisted,
			EntityType: audit.EntityEvaluation,
			EntityID:   req.Input.Project.ID,
			Detail: audit.EvaluationPersistedDetail{
				ProjectID:           req.Input.Project.ID,
				InputHash:           result.InputHash,
				ViolationsPersisted: len(result.Violations),
			},
			Actor: actorOf(c),
		})
	}

	// evaluation.executed is opt-in (AUDIT_EVALUATIONS=true).
	if s.deps.AuditEvaluations {
		_ = s.deps.AuditLog.Log(ctx, storage.AuditEvent{
			EventType:  audit.EventEvaluationExecuted,
			EntityType: audit.EntityEvaluation,
			EntityID:   req.Input.Project.ID,
			Detail: audit.EvaluationExecutedDetail{
				ProjectID: req.Input.Project.ID,
				InputHash: result.InputHash,
				Stats: audit.EvaluationStats{
					DurationMS:    result.Stats.DurationMS,
					PoliciesRun:   result.Stats.PoliciesRun,
					ViolationsOut: result.Stats.ViolationsOut,
				},
			},
			Actor: actorOf(c),
		})
	}

	skipped := result.Skipped
	if skipped == nil {
		skipped = []evaluator.SkippedPolicy{}
	}
	resultBody := gin.H{
		"violations": result.Violations,
		"skipped":    skipped,
		"stats":      result.Stats,
	}
	if c.Query("includeDisabled") == "true" || req.Options.IncludeDisabled {
		disabled := result.DisabledByOverride
		if disabled == nil {
			disabled = []evaluator.Violation{}
		}
		resultBody["disabledByOverride"] = disabled
	}

	c.JSON(200, gin.H{"result": resultBody})
}
