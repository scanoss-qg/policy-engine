package api

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/scanoss/policy-engine/internal/storage"
)

type componentRefResponse struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Purl    string `json:"purl,omitempty"`
}

type violationResponse struct {
	ID               string               `json:"id"`
	PolicyID         string               `json:"policyId"`
	PolicyVersion    int                  `json:"policyVersion"`
	Severity         string               `json:"severity"`
	Component        componentRefResponse `json:"component"`
	Evidence         json.RawMessage      `json:"evidence"`
	EvaluatedAt      string               `json:"evaluatedAt"`
	InputHash        string               `json:"inputHash,omitempty"`
	State            string               `json:"state"`
	OriginalSeverity string               `json:"originalSeverity,omitempty"`
	OverrideID       string               `json:"overrideId,omitempty"`
	OverrideAction   string               `json:"overrideAction,omitempty"`
}

func toViolationResponse(v storage.Violation) violationResponse {
	evidence := v.EvidenceJSON
	if len(evidence) == 0 {
		evidence = json.RawMessage("{}")
	}
	return violationResponse{
		ID:            v.ID,
		PolicyID:      v.PolicyID,
		PolicyVersion: v.PolicyVersion,
		Severity:      v.Severity,
		Component: componentRefResponse{
			Name: v.ComponentName, Version: v.ComponentVersion, Purl: v.ComponentPurl,
		},
		Evidence:         json.RawMessage(evidence),
		EvaluatedAt:      v.EvaluatedAt.UTC().Format(time.RFC3339),
		InputHash:        v.InputHash,
		State:            v.State,
		OriginalSeverity: v.OriginalSeverity,
		OverrideID:       v.OverrideID,
		OverrideAction:   v.OverrideAction,
	}
}

func (s *server) listViolations(c *gin.Context) {
	filter := storage.ViolationFilter{
		PolicyID:  c.Query("policyId"),
		ProjectID: c.Query("projectId"),
		State:     c.Query("state"),
		Severity:  c.Query("severity"),
		Limit:     parseLimit(c),
		Cursor:    c.Query("cursor"),
	}
	if since, ok := parseQueryTime(c, "since"); ok {
		filter.Since = since
	}
	if until, ok := parseQueryTime(c, "until"); ok {
		filter.Until = until
	}

	page, next, total, err := s.deps.Violations.List(c.Request.Context(), filter)
	if err != nil {
		respondError(c, 500, codeInternalError, err.Error())
		return
	}
	out := make([]violationResponse, 0, len(page))
	for _, v := range page {
		out = append(out, toViolationResponse(v))
	}
	c.JSON(200, gin.H{
		"violations": out,
		"pagination": pagination{Limit: filter.Limit, NextCursor: next},
		"totalCount": total,
	})
}

func (s *server) getViolation(c *gin.Context) {
	v, err := s.deps.Violations.Get(c.Request.Context(), c.Param("id"))
	if errors.Is(err, storage.ErrNotFound) {
		respondError(c, 404, codeViolationNotFound, "no violation with id "+c.Param("id"))
		return
	}
	if err != nil {
		respondError(c, 500, codeInternalError, err.Error())
		return
	}
	c.JSON(200, gin.H{"violation": toViolationResponse(v)})
}

type stateTransitionRequest struct {
	Reason string `json:"reason"`
}

func (s *server) suppressViolation(c *gin.Context) {
	s.transitionViolation(c, "suppressed")
}

func (s *server) resolveViolation(c *gin.Context) {
	s.transitionViolation(c, "resolved")
}

func (s *server) transitionViolation(c *gin.Context, newState string) {
	var req stateTransitionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, 400, codeValidationFailed, "invalid request body: "+err.Error())
		return
	}
	err := s.deps.Violations.SetState(c.Request.Context(), c.Param("id"), newState, actorOf(c), req.Reason)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		respondError(c, 404, codeViolationNotFound, "no violation with id "+c.Param("id"))
	case errors.Is(err, storage.ErrInvalidStateTransition):
		respondError(c, 400, codeInvalidTransition, err.Error())
	case err != nil:
		respondError(c, 500, codeInternalError, err.Error())
	default:
		c.Status(204)
	}
}

// parseQueryTime parses an RFC3339 query parameter. It returns ok=false when
// the parameter is absent or unparseable (unparseable values are ignored).
func parseQueryTime(c *gin.Context, name string) (*time.Time, bool) {
	s := c.Query(name)
	if s == "" {
		return nil, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, false
	}
	return &t, true
}
