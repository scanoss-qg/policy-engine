package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/scanoss/policy-engine/internal/evaluator"
	"github.com/scanoss/policy-engine/internal/ir"
)

// The evaluator (spec 05) consumes its own narrow interfaces over parsed IR;
// the storage layer (spec 08) speaks in persisted, string-typed rows. These
// adapters bridge the two so the bootstrap can hand storage repositories to
// evaluator.New. The evaluator never imports storage.

type evalPolicyRepo struct {
	policies PolicyRepository
	sysState SystemStateRepository
}

// NewEvaluatorPolicyRepo adapts the storage policy + system-state repositories
// to the evaluator.PolicyRepository interface.
func NewEvaluatorPolicyRepo(p PolicyRepository, s SystemStateRepository) evaluator.PolicyRepository {
	return &evalPolicyRepo{policies: p, sysState: s}
}

func (a *evalPolicyRepo) ListActive(ctx context.Context) ([]ir.Policy, error) {
	stored, err := a.policies.ListActive(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ir.Policy, 0, len(stored))
	for _, sp := range stored {
		var p ir.Policy
		if err := json.Unmarshal(sp.IRJSON, &p); err != nil {
			return nil, fmt.Errorf("evaluator adapter: parse policy %s: %w", sp.ID, err)
		}
		p.Metadata.Version = sp.Version // the version column is authoritative
		out = append(out, p)
	}
	return out, nil
}

func (a *evalPolicyRepo) GetPolicyGeneration(ctx context.Context) (int64, error) {
	return a.sysState.GetPolicyGeneration(ctx)
}

type evalOverrideRepo struct {
	overrides OverrideRepository
}

// NewEvaluatorOverrideRepo adapts the storage override repository to the
// evaluator.OverrideRepository interface.
func NewEvaluatorOverrideRepo(o OverrideRepository) evaluator.OverrideRepository {
	return &evalOverrideRepo{overrides: o}
}

func (a *evalOverrideRepo) ListActiveForProject(ctx context.Context, projectID string) ([]evaluator.Override, error) {
	stored, err := a.overrides.ListActiveForProject(ctx, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]evaluator.Override, 0, len(stored))
	for _, so := range stored {
		out = append(out, toEvaluatorOverride(so))
	}
	return out, nil
}

func (a *evalOverrideRepo) ExpireDue(ctx context.Context, now time.Time) (int, error) {
	return a.overrides.ExpireDue(ctx, now)
}

type evalAuditSink struct {
	logger AuditLogger
}

// NewEvaluatorAuditSink adapts the storage AuditLogger to the
// evaluator.AuditSink interface so the evaluator can emit reload-lifecycle and
// policy.compile_failed events.
func NewEvaluatorAuditSink(logger AuditLogger) evaluator.AuditSink {
	return &evalAuditSink{logger: logger}
}

func (s *evalAuditSink) Log(ctx context.Context, e evaluator.AuditEvent) error {
	return s.logger.Log(ctx, AuditEvent{
		EventType:  e.EventType,
		EntityType: e.EntityType,
		EntityID:   e.EntityID,
		Detail:     e.Detail,
		Actor:      e.Actor,
	})
}

func toEvaluatorOverride(so Override) evaluator.Override {
	var newSeverity *evaluator.Severity
	if so.NewSeverity != nil {
		s := ir.Severity(*so.NewSeverity)
		newSeverity = &s
	}
	return evaluator.Override{
		ID:                    so.ID,
		PolicyID:              so.PolicyID,
		ProjectID:             so.ProjectID,
		Action:                evaluator.OverrideAction(so.Action),
		NewSeverity:           newSeverity,
		Justification:         so.Justification,
		CreatedBy:             so.CreatedBy,
		CreatedAt:             so.CreatedAt,
		CreatedAgainstVersion: so.CreatedAgainstVersion,
		ApprovedBy:            so.ApprovedBy,
		ApprovedAt:            so.ApprovedAt,
		State:                 evaluator.OverrideState(so.State),
		ExpiresAt:             so.ExpiresAt,
		RevokedBy:             so.RevokedBy,
		RevokedAt:             so.RevokedAt,
		RevokeReason:          so.RevokeReason,
	}
}
