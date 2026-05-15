package api

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/scanoss/policy-engine/internal/ir"
	"github.com/scanoss/policy-engine/internal/storage"
)

type createOverrideRequest struct {
	PolicyID      string `json:"policyId"`
	ProjectID     string `json:"projectId"`
	Action        string `json:"action"`
	NewSeverity   string `json:"newSeverity"`
	Justification string `json:"justification"`
	ExpiresAt     string `json:"expiresAt"`
}

type overrideResponse struct {
	ID                    string `json:"id"`
	PolicyID              string `json:"policyId"`
	ProjectID             string `json:"projectId"`
	Action                string `json:"action"`
	NewSeverity           string `json:"newSeverity,omitempty"`
	Justification         string `json:"justification"`
	CreatedBy             string `json:"createdBy"`
	CreatedAt             string `json:"createdAt"`
	CreatedAgainstVersion int    `json:"createdAgainstVersion"`
	State                 string `json:"state"`
	ExpiresAt             string `json:"expiresAt,omitempty"`
}

func toOverrideResponse(o storage.Override) overrideResponse {
	resp := overrideResponse{
		ID:                    o.ID,
		PolicyID:              o.PolicyID,
		ProjectID:             o.ProjectID,
		Action:                o.Action,
		Justification:         o.Justification,
		CreatedBy:             o.CreatedBy,
		CreatedAt:             o.CreatedAt.UTC().Format(time.RFC3339),
		CreatedAgainstVersion: o.CreatedAgainstVersion,
		State:                 o.State,
	}
	if o.NewSeverity != nil {
		resp.NewSeverity = *o.NewSeverity
	}
	if o.ExpiresAt != nil {
		resp.ExpiresAt = o.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return resp
}

func (s *server) createOverride(c *gin.Context) {
	var req createOverrideRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, 400, codeValidationFailed, "invalid request body: "+err.Error())
		return
	}
	ctx := c.Request.Context()

	// Static validation.
	if req.ProjectID == "" {
		respondError(c, 400, codeOverrideBadAction, "projectId is required")
		return
	}
	if req.Justification == "" {
		respondError(c, 400, codeOverrideBadAction, "justification is required")
		return
	}
	switch req.Action {
	case "change_severity":
		if req.NewSeverity != "FAIL" && req.NewSeverity != "WARN" && req.NewSeverity != "INFO" {
			respondError(c, 400, codeOverrideBadAction, "change_severity requires newSeverity FAIL|WARN|INFO")
			return
		}
	case "disable":
		if req.NewSeverity != "" {
			respondError(c, 400, codeOverrideBadAction, "disable must not carry newSeverity")
			return
		}
	default:
		respondError(c, 400, codeOverrideBadAction, "action must be change_severity or disable")
		return
	}

	var expiresAt *time.Time
	if req.ExpiresAt != "" {
		t, err := time.Parse(time.RFC3339, req.ExpiresAt)
		if err != nil {
			respondError(c, 400, codeOverrideBadAction, "expiresAt must be an RFC3339 timestamp")
			return
		}
		if !t.After(time.Now()) {
			respondError(c, 400, codeOverrideBadAction, "expiresAt must be in the future")
			return
		}
		expiresAt = &t
	}

	// Target policy must exist and be enterprise-scoped.
	policy, err := s.deps.Policies.GetActive(ctx, req.PolicyID)
	if errors.Is(err, storage.ErrNotFound) {
		respondError(c, 404, codePolicyNotFound, "no active policy with id "+req.PolicyID)
		return
	}
	if err != nil {
		respondError(c, 500, codeInternalError, err.Error())
		return
	}
	var policyIR ir.Policy
	if err := json.Unmarshal(policy.IRJSON, &policyIR); err != nil {
		respondError(c, 500, codeInternalError, "stored policy IR is corrupt: "+err.Error())
		return
	}
	if policyIR.Metadata.Scope.Level != "enterprise" {
		respondError(c, 400, codeOverrideNotEnt, "only enterprise-scoped policies can be overridden")
		return
	}

	o := storage.Override{
		PolicyID:              req.PolicyID,
		ProjectID:             req.ProjectID,
		Action:                req.Action,
		Justification:         req.Justification,
		CreatedBy:             actorOf(c),
		CreatedAgainstVersion: policy.Version,
		ExpiresAt:             expiresAt,
	}
	if req.Action == "change_severity" {
		o.NewSeverity = &req.NewSeverity
	}

	created, err := s.deps.Overrides.Create(ctx, o)
	if errors.Is(err, storage.ErrOverrideExists) {
		respondError(c, 409, codeOverrideExists,
			"an active override already exists for this policy/project")
		return
	}
	if err != nil {
		respondError(c, 500, codeInternalError, err.Error())
		return
	}
	c.JSON(201, gin.H{"override": toOverrideResponse(created)})
}

func (s *server) getOverride(c *gin.Context) {
	o, err := s.deps.Overrides.Get(c.Request.Context(), c.Param("id"))
	if errors.Is(err, storage.ErrNotFound) {
		respondError(c, 404, codeOverrideNotFound, "no override with id "+c.Param("id"))
		return
	}
	if err != nil {
		respondError(c, 500, codeInternalError, err.Error())
		return
	}
	c.JSON(200, gin.H{"override": toOverrideResponse(o)})
}

func (s *server) listOverrides(c *gin.Context) {
	all, err := s.deps.Overrides.ListActive(c.Request.Context())
	if err != nil {
		respondError(c, 500, codeInternalError, err.Error())
		return
	}
	policyID := c.Query("policyId")
	projectID := c.Query("projectId")
	state := c.Query("state")

	filtered := make([]storage.Override, 0, len(all))
	for _, o := range all {
		if policyID != "" && o.PolicyID != policyID {
			continue
		}
		if projectID != "" && o.ProjectID != projectID {
			continue
		}
		if state != "" && o.State != state {
			continue
		}
		filtered = append(filtered, o)
	}

	limit := parseLimit(c)
	offset := decodeOffset(c.Query("cursor"))
	page, next := paginateSlice(filtered, offset, limit)

	out := make([]overrideResponse, 0, len(page))
	for _, o := range page {
		out = append(out, toOverrideResponse(o))
	}
	c.JSON(200, gin.H{
		"overrides":  out,
		"pagination": pagination{Limit: limit, NextCursor: next},
		"totalCount": len(filtered),
	})
}

func (s *server) revokeOverride(c *gin.Context) {
	var req stateTransitionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, 400, codeValidationFailed, "invalid request body: "+err.Error())
		return
	}
	err := s.deps.Overrides.Revoke(c.Request.Context(), c.Param("id"), actorOf(c), req.Reason)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		respondError(c, 404, codeOverrideNotFound, "no override with id "+c.Param("id"))
	case errors.Is(err, storage.ErrInvalidStateTransition):
		respondError(c, 400, codeInvalidTransition, err.Error())
	case err != nil:
		respondError(c, 500, codeInternalError, err.Error())
	default:
		c.Status(204)
	}
}
