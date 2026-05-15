package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/scanoss/policy-engine/internal/audit"
	"github.com/scanoss/policy-engine/internal/compiler"
	"github.com/scanoss/policy-engine/internal/ir"
	"github.com/scanoss/policy-engine/internal/storage"
)

type policyResponse struct {
	ID        string          `json:"id"`
	Version   int             `json:"version"`
	Status    string          `json:"status"`
	CreatedAt string          `json:"createdAt"`
	CreatedBy string          `json:"createdBy"`
	IR        json.RawMessage `json:"ir"`
}

func toPolicyResponse(p storage.Policy) policyResponse {
	return policyResponse{
		ID:        p.ID,
		Version:   p.Version,
		Status:    p.Status,
		CreatedAt: p.CreatedAt.UTC().Format(time.RFC3339),
		CreatedBy: p.CreatedBy,
		IR:        json.RawMessage(p.IRJSON),
	}
}

type policyVersionResponse struct {
	PolicyID   string `json:"policyId"`
	Version    int    `json:"version"`
	Status     string `json:"status"`
	IRHash     string `json:"irHash"`
	CreatedAt  string `json:"createdAt"`
	CreatedBy  string `json:"createdBy"`
	ChangeNote string `json:"changeNote,omitempty"`
}

type affectedOverride struct {
	ID                    string `json:"id"`
	ProjectID             string `json:"projectId"`
	CreatedAgainstVersion int    `json:"createdAgainstVersion"`
	CreatedAt             string `json:"createdAt"`
	Justification         string `json:"justification"`
}

// validationDetail turns a compiler validation error into a fieldIssue. The
// compiler's messages lead with the IR path of the problem, so the first token
// is used as the field when it looks like a path.
func validationDetail(err error) fieldIssue {
	msg := err.Error()
	if i := strings.IndexByte(msg, ' '); i > 0 {
		head, rest := msg[:i], msg[i+1:]
		if strings.ContainsAny(head, ".[") {
			return fieldIssue{Field: head, Issue: rest}
		}
	}
	return fieldIssue{Issue: msg}
}

// triggerReload runs a synchronous, non-fatal reload after a policy mutation
// (M2 in spec/10-policy-lifecycle.md). It is synchronous rather than a
// goroutine so single-process deployments and tests observe the new state
// immediately; a reload failure is logged, not returned, since the write has
// already committed.
func (s *server) triggerReload(ctx context.Context) {
	if err := s.deps.Evaluator.Reload(ctx); err != nil {
		s.deps.Logger.Error("post-write reload failed", "err", err)
	}
}

// parsePolicyBody reads the request body, parses it as IR, and runs the
// compiler's validation stage. It writes the error response itself and returns
// ok=false on failure.
func (s *server) parsePolicyBody(c *gin.Context) (raw []byte, p ir.Policy, ok bool) {
	raw, err := io.ReadAll(c.Request.Body)
	if err != nil {
		respondError(c, 400, codeValidationFailed, "cannot read request body")
		return nil, ir.Policy{}, false
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		respondError(c, 400, codeValidationFailed, "request body is not valid JSON: "+err.Error())
		return nil, ir.Policy{}, false
	}
	if err := compiler.Validate(&p); err != nil {
		respondError(c, 400, codeValidationFailed, "policy failed validation", validationDetail(err))
		return nil, ir.Policy{}, false
	}
	return raw, p, true
}

func (s *server) createPolicy(c *gin.Context) {
	raw, p, ok := s.parsePolicyBody(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()

	if _, err := s.deps.Policies.GetActive(ctx, p.Metadata.ID); err == nil {
		respondError(c, 409, codePolicyIDConflict, "a policy with id "+p.Metadata.ID+" already exists")
		return
	} else if !errors.Is(err, storage.ErrNotFound) {
		respondError(c, 500, codeInternalError, err.Error())
		return
	}

	saved, err := s.deps.Policies.Save(ctx, raw, actorOf(c), "")
	if err != nil {
		respondError(c, 500, codeInternalError, "save failed: "+err.Error())
		return
	}
	s.triggerReload(ctx)
	c.JSON(201, gin.H{"policy": toPolicyResponse(saved)})
}

func (s *server) updatePolicy(c *gin.Context) {
	id := c.Param("id")
	raw, p, ok := s.parsePolicyBody(c)
	if !ok {
		return
	}
	if p.Metadata.ID != id {
		respondError(c, 400, codeValidationFailed,
			"metadata.id does not match the path id",
			fieldIssue{Field: "metadata.id", Issue: "expected " + id})
		return
	}
	ctx := c.Request.Context()

	saved, err := s.deps.Policies.Save(ctx, raw, actorOf(c), c.GetHeader("X-Change-Note"))
	if err != nil {
		respondError(c, 500, codeInternalError, "save failed: "+err.Error())
		return
	}

	resp := gin.H{"policy": toPolicyResponse(saved)}
	affected, err := s.deps.Overrides.ListActiveForPolicy(ctx, id)
	if err != nil {
		respondError(c, 500, codeInternalError, err.Error())
		return
	}
	if len(affected) > 0 {
		resp["affectedOverrides"] = toAffectedOverrides(affected)
		refs := make([]audit.AffectedOverrideRef, 0, len(affected))
		for _, o := range affected {
			refs = append(refs, audit.AffectedOverrideRef{OverrideID: o.ID, ProjectID: o.ProjectID})
		}
		fromVersion := saved.Version - 1
		if fromVersion < 1 {
			fromVersion = saved.Version
		}
		_ = s.deps.AuditLog.Log(ctx, storage.AuditEvent{
			EventType:  audit.EventPolicyUpdatedWithActiveOverrides,
			EntityType: audit.EntityPolicy,
			EntityID:   id,
			Detail: audit.PolicyUpdatedWithActiveOverridesDetail{
				FromVersion:       fromVersion,
				ToVersion:         saved.Version,
				AffectedOverrides: refs,
			},
			Actor: actorOf(c),
		})
	}

	s.triggerReload(ctx)
	c.JSON(200, resp)
}

func toAffectedOverrides(overrides []storage.Override) []affectedOverride {
	out := make([]affectedOverride, 0, len(overrides))
	for _, o := range overrides {
		out = append(out, affectedOverride{
			ID:                    o.ID,
			ProjectID:             o.ProjectID,
			CreatedAgainstVersion: o.CreatedAgainstVersion,
			CreatedAt:             o.CreatedAt.UTC().Format(time.RFC3339),
			Justification:         o.Justification,
		})
	}
	return out
}

func (s *server) validatePolicy(c *gin.Context) {
	if _, _, ok := s.parsePolicyBody(c); !ok {
		return
	}
	c.JSON(200, gin.H{"valid": true})
}

func (s *server) getPolicy(c *gin.Context) {
	p, err := s.deps.Policies.GetActive(c.Request.Context(), c.Param("id"))
	if errors.Is(err, storage.ErrNotFound) {
		respondError(c, 404, codePolicyNotFound, "no active policy with id "+c.Param("id"))
		return
	}
	if err != nil {
		respondError(c, 500, codeInternalError, err.Error())
		return
	}
	c.JSON(200, gin.H{"policy": toPolicyResponse(p)})
}

func (s *server) listPolicies(c *gin.Context) {
	all, err := s.deps.Policies.ListActive(c.Request.Context())
	if err != nil {
		respondError(c, 500, codeInternalError, err.Error())
		return
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })

	limit := parseLimit(c)
	offset := decodeOffset(c.Query("cursor"))
	page, next := paginateSlice(all, offset, limit)

	resp := make([]policyResponse, 0, len(page))
	for _, p := range page {
		resp = append(resp, toPolicyResponse(p))
	}
	c.JSON(200, gin.H{
		"policies":   resp,
		"pagination": pagination{Limit: limit, NextCursor: next},
		"totalCount": len(all),
	})
}

func (s *server) listPolicyVersions(c *gin.Context) {
	versions, err := s.deps.Policies.ListVersions(c.Request.Context(), c.Param("id"))
	if err != nil {
		respondError(c, 500, codeInternalError, err.Error())
		return
	}
	if len(versions) == 0 {
		respondError(c, 404, codePolicyNotFound, "no policy with id "+c.Param("id"))
		return
	}
	out := make([]policyVersionResponse, 0, len(versions))
	for _, v := range versions {
		out = append(out, policyVersionResponse{
			PolicyID:   v.PolicyID,
			Version:    v.Version,
			Status:     v.Status,
			IRHash:     v.IRHash,
			CreatedAt:  v.CreatedAt.UTC().Format(time.RFC3339),
			CreatedBy:  v.CreatedBy,
			ChangeNote: v.ChangeNote,
		})
	}
	c.JSON(200, gin.H{"versions": out})
}

func (s *server) getPolicyVersion(c *gin.Context) {
	version, err := strconv.Atoi(c.Param("version"))
	if err != nil || version < 1 {
		respondError(c, 400, codeValidationFailed, "version must be a positive integer")
		return
	}
	p, err := s.deps.Policies.Get(c.Request.Context(), c.Param("id"), version)
	if errors.Is(err, storage.ErrNotFound) {
		respondError(c, 404, codeVersionNotFound, "no such policy version")
		return
	}
	if err != nil {
		respondError(c, 500, codeInternalError, err.Error())
		return
	}
	c.JSON(200, gin.H{"policy": toPolicyResponse(p)})
}

func (s *server) archivePolicy(c *gin.Context) {
	ctx := c.Request.Context()
	err := s.deps.Policies.Archive(ctx, c.Param("id"), actorOf(c), c.GetHeader("X-Reason"))
	if errors.Is(err, storage.ErrNotFound) {
		respondError(c, 404, codePolicyNotFound, "no active policy with id "+c.Param("id"))
		return
	}
	if err != nil {
		respondError(c, 500, codeInternalError, err.Error())
		return
	}
	s.triggerReload(ctx)
	c.Status(204)
}
