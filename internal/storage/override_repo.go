package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/scanoss/policy-engine/internal/audit"
)

// OverrideRepository persists project-level policy overrides.
type OverrideRepository interface {
	// Create inserts a new active override. It rejects a duplicate active
	// override for the same (policy_id, project_id) with ErrOverrideExists.
	Create(ctx context.Context, o Override) (Override, error)
	// Get returns an override by id. ErrNotFound if it does not exist.
	Get(ctx context.Context, id string) (Override, error)
	// GetActive returns the active override for (policyID, projectID), or nil
	// if none exists.
	GetActive(ctx context.Context, policyID, projectID string) (*Override, error)
	// ListActiveForProject returns all active overrides for a project.
	ListActiveForProject(ctx context.Context, projectID string) ([]Override, error)
	// ListActiveForPolicy returns all active overrides referencing a policy,
	// across every project.
	ListActiveForPolicy(ctx context.Context, policyID string) ([]Override, error)
	// ListActive returns every active override. The API's GET /overrides
	// filters this in memory.
	ListActive(ctx context.Context) ([]Override, error)
	// Revoke transitions an active override to the revoked state.
	Revoke(ctx context.Context, id, actor, reason string) error
	// ExpireDue transitions every active override with expires_at <= now to
	// expired, writing one audit event per override. It returns the count.
	ExpireDue(ctx context.Context, now time.Time) (int, error)
}

type overrideRepo struct {
	db    *sql.DB
	audit AuditLogger
}

// NewOverrideRepository returns an OverrideRepository backed by db.
func NewOverrideRepository(db *sql.DB, auditLogger AuditLogger) OverrideRepository {
	return &overrideRepo{db: db, audit: auditLogger}
}

const overrideColumns = `id, policy_id, project_id, action, new_severity, justification,
	created_by, created_at, created_against_version, approved_by, approved_at,
	state, expires_at, revoked_by, revoked_at, revoke_reason`

func (r *overrideRepo) Create(ctx context.Context, o Override) (Override, error) {
	if o.ID == "" {
		o.ID = newULID()
	}
	if o.CreatedAt.IsZero() {
		o.CreatedAt = time.Now().UTC()
	}
	o.State = "active"

	err := withTx(ctx, r.db, func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM overrides WHERE policy_id = ? AND project_id = ? AND state = 'active'`,
			o.PolicyID, o.ProjectID).Scan(&count); err != nil {
			return fmt.Errorf("override: dup check: %w", err)
		}
		if count > 0 {
			return ErrOverrideExists
		}

		var newSeverity sql.NullString
		if o.NewSeverity != nil {
			newSeverity = sql.NullString{String: *o.NewSeverity, Valid: true}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO overrides (`+overrideColumns+`)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			o.ID, o.PolicyID, o.ProjectID, o.Action, newSeverity, o.Justification,
			o.CreatedBy, formatTS(o.CreatedAt), o.CreatedAgainstVersion,
			nullString(o.ApprovedBy), nullTime(o.ApprovedAt), o.State,
			nullTime(o.ExpiresAt), nullString(o.RevokedBy), nullTime(o.RevokedAt),
			nullString(o.RevokeReason),
		); err != nil {
			return fmt.Errorf("override: insert: %w", err)
		}

		detail := audit.OverrideCreatedDetail{
			PolicyID:              o.PolicyID,
			ProjectID:             o.ProjectID,
			Action:                o.Action,
			Justification:         o.Justification,
			CreatedAgainstVersion: o.CreatedAgainstVersion,
		}
		if o.NewSeverity != nil {
			detail.NewSeverity = *o.NewSeverity
		}
		if o.ExpiresAt != nil {
			detail.ExpiresAt = formatTS(*o.ExpiresAt)
		}
		return r.audit.LogTx(ctx, tx, AuditEvent{
			EventType:  audit.EventOverrideCreated,
			EntityType: audit.EntityOverride,
			EntityID:   o.ID,
			Detail:     detail,
			Actor:      o.CreatedBy,
			OccurredAt: o.CreatedAt,
		})
	})
	if err != nil {
		return Override{}, err
	}
	return o, nil
}

func (r *overrideRepo) Get(ctx context.Context, id string) (Override, error) {
	o, found, err := scanOverrideRow(r.db.QueryRowContext(ctx,
		`SELECT `+overrideColumns+` FROM overrides WHERE id = ?`, id))
	if err != nil {
		return Override{}, err
	}
	if !found {
		return Override{}, ErrNotFound
	}
	return o, nil
}

func (r *overrideRepo) GetActive(ctx context.Context, policyID, projectID string) (*Override, error) {
	o, found, err := scanOverrideRow(r.db.QueryRowContext(ctx,
		`SELECT `+overrideColumns+` FROM overrides
		 WHERE policy_id = ? AND project_id = ? AND state = 'active'`, policyID, projectID))
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	return &o, nil
}

func (r *overrideRepo) ListActiveForProject(ctx context.Context, projectID string) ([]Override, error) {
	return r.listActive(ctx, `project_id = ?`, projectID)
}

func (r *overrideRepo) ListActiveForPolicy(ctx context.Context, policyID string) ([]Override, error) {
	return r.listActive(ctx, `policy_id = ?`, policyID)
}

func (r *overrideRepo) ListActive(ctx context.Context) ([]Override, error) {
	return r.queryOverrides(ctx,
		`SELECT `+overrideColumns+` FROM overrides WHERE state = 'active' ORDER BY created_at`)
}

func (r *overrideRepo) listActive(ctx context.Context, cond string, arg string) ([]Override, error) {
	return r.queryOverrides(ctx,
		`SELECT `+overrideColumns+` FROM overrides WHERE `+cond+` AND state = 'active' ORDER BY created_at`,
		arg)
}

func (r *overrideRepo) queryOverrides(ctx context.Context, query string, args ...interface{}) ([]Override, error) {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("override: list: %w", err)
	}
	defer rows.Close()

	var out []Override
	for rows.Next() {
		o, err := scanOverrideCols(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (r *overrideRepo) Revoke(ctx context.Context, id, actor, reason string) error {
	return withTx(ctx, r.db, func(tx *sql.Tx) error {
		var state, policyID, projectID string
		err := tx.QueryRowContext(ctx,
			`SELECT state, policy_id, project_id FROM overrides WHERE id = ?`, id).
			Scan(&state, &policyID, &projectID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("override: read state: %w", err)
		}
		if state != "active" {
			return fmt.Errorf("%w: cannot revoke override in state %q", ErrInvalidStateTransition, state)
		}

		now := time.Now().UTC()
		if _, err := tx.ExecContext(ctx,
			`UPDATE overrides SET state = 'revoked', revoked_by = ?, revoked_at = ?, revoke_reason = ?
			 WHERE id = ?`, actor, formatTS(now), nullString(reason), id); err != nil {
			return fmt.Errorf("override: revoke: %w", err)
		}
		return r.audit.LogTx(ctx, tx, AuditEvent{
			EventType:  audit.EventOverrideRevoked,
			EntityType: audit.EntityOverride,
			EntityID:   id,
			Detail:     audit.OverrideRevokedDetail{PolicyID: policyID, ProjectID: projectID, Reason: reason},
			Actor:      actor,
			OccurredAt: now,
		})
	})
}

func (r *overrideRepo) ExpireDue(ctx context.Context, now time.Time) (int, error) {
	var count int
	err := withTx(ctx, r.db, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT id, policy_id, project_id, expires_at FROM overrides
			 WHERE state = 'active' AND expires_at IS NOT NULL AND expires_at <= ?`,
			formatTS(now))
		if err != nil {
			return fmt.Errorf("override: select due: %w", err)
		}
		type dueOverride struct{ id, policyID, projectID, expiresAt string }
		var due []dueOverride
		for rows.Next() {
			var d dueOverride
			if err := rows.Scan(&d.id, &d.policyID, &d.projectID, &d.expiresAt); err != nil {
				rows.Close()
				return err
			}
			due = append(due, d)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		for _, d := range due {
			if _, err := tx.ExecContext(ctx,
				`UPDATE overrides SET state = 'expired' WHERE id = ? AND state = 'active'`, d.id); err != nil {
				return fmt.Errorf("override: expire %s: %w", d.id, err)
			}
			if err := r.audit.LogTx(ctx, tx, AuditEvent{
				EventType:  audit.EventOverrideExpired,
				EntityType: audit.EntityOverride,
				EntityID:   d.id,
				Detail: audit.OverrideExpiredDetail{
					PolicyID:  d.policyID,
					ProjectID: d.projectID,
					ExpiresAt: d.expiresAt,
				},
				Actor:      "system",
				OccurredAt: now,
			}); err != nil {
				return err
			}
		}
		count = len(due)
		return nil
	})
	return count, err
}

// --- scanning ----------------------------------------------------------------

func scanOverrideCols(s rowScanner) (Override, error) {
	var (
		o            Override
		newSeverity  sql.NullString
		approvedBy   sql.NullString
		approvedAt   sql.NullString
		createdAt    string
		expiresAt    sql.NullString
		revokedBy    sql.NullString
		revokedAt    sql.NullString
		revokeReason sql.NullString
	)
	if err := s.Scan(&o.ID, &o.PolicyID, &o.ProjectID, &o.Action, &newSeverity,
		&o.Justification, &o.CreatedBy, &createdAt, &o.CreatedAgainstVersion,
		&approvedBy, &approvedAt, &o.State, &expiresAt, &revokedBy, &revokedAt,
		&revokeReason); err != nil {
		return Override{}, err
	}
	var err error
	if o.CreatedAt, err = parseTS(createdAt); err != nil {
		return Override{}, err
	}
	if o.ApprovedAt, err = timePtr(approvedAt); err != nil {
		return Override{}, err
	}
	if o.ExpiresAt, err = timePtr(expiresAt); err != nil {
		return Override{}, err
	}
	if o.RevokedAt, err = timePtr(revokedAt); err != nil {
		return Override{}, err
	}
	if newSeverity.Valid {
		o.NewSeverity = &newSeverity.String
	}
	o.ApprovedBy = approvedBy.String
	o.RevokedBy = revokedBy.String
	o.RevokeReason = revokeReason.String
	return o, nil
}

func scanOverrideRow(row *sql.Row) (Override, bool, error) {
	o, err := scanOverrideCols(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Override{}, false, nil
	}
	if err != nil {
		return Override{}, false, fmt.Errorf("override: scan: %w", err)
	}
	return o, true, nil
}
