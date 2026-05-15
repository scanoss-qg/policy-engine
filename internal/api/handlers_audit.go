package api

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/scanoss/policy-engine/internal/storage"
)

type auditResponse struct {
	ID         string          `json:"id"`
	EventType  string          `json:"eventType"`
	EntityType string          `json:"entityType"`
	EntityID   string          `json:"entityId"`
	Detail     json.RawMessage `json:"detail,omitempty"`
	Actor      string          `json:"actor"`
	OccurredAt string          `json:"occurredAt"`
}

func toAuditResponse(r storage.AuditRecord) auditResponse {
	resp := auditResponse{
		ID:         r.ID,
		EventType:  r.EventType,
		EntityType: r.EntityType,
		EntityID:   r.EntityID,
		Actor:      r.Actor,
		OccurredAt: r.OccurredAt.UTC().Format(time.RFC3339),
	}
	if len(r.DetailJSON) > 0 {
		resp.Detail = json.RawMessage(r.DetailJSON)
	}
	return resp
}

func (s *server) listAudit(c *gin.Context) {
	filter := storage.AuditFilter{
		EventType:  c.Query("eventType"),
		EntityType: c.Query("entityType"),
		EntityID:   c.Query("entityId"),
		Actor:      c.Query("actor"),
		Limit:      parseLimit(c),
		Cursor:     c.Query("cursor"),
	}
	if since, ok := parseQueryTime(c, "since"); ok {
		filter.Since = since
	}
	if until, ok := parseQueryTime(c, "until"); ok {
		filter.Until = until
	}

	events, next, err := s.deps.Audit.ListAuditEvents(c.Request.Context(), filter)
	if err != nil {
		respondError(c, 500, codeInternalError, err.Error())
		return
	}
	out := make([]auditResponse, 0, len(events))
	for _, e := range events {
		out = append(out, toAuditResponse(e))
	}
	c.JSON(200, gin.H{
		"events":     out,
		"pagination": pagination{Limit: filter.Limit, NextCursor: next},
	})
}

func (s *server) getAudit(c *gin.Context) {
	rec, err := s.deps.Audit.GetAuditEvent(c.Request.Context(), c.Param("id"))
	if errors.Is(err, storage.ErrNotFound) {
		respondError(c, 404, codeInternalError, "no audit event with id "+c.Param("id"))
		return
	}
	if err != nil {
		respondError(c, 500, codeInternalError, err.Error())
		return
	}
	c.JSON(200, gin.H{"event": toAuditResponse(rec)})
}
