package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/scanoss/policy-engine/internal/audit"
	"github.com/scanoss/policy-engine/internal/ir"
)

// PolicyRepository persists policy versions. Save/Archive run in a transaction
// that also bumps the policy_generation counter and writes an audit event.
type PolicyRepository interface {
	// Save inserts a new active version of a policy, archiving the previous
	// active version. Idempotent: if the IR hash matches the active version it
	// returns that version without inserting.
	Save(ctx context.Context, irJSON []byte, actor, changeNote string) (Policy, error)
	// Get returns a specific version. ErrNotFound if it does not exist.
	Get(ctx context.Context, policyID string, version int) (Policy, error)
	// GetActive returns the currently active version. ErrNotFound if none.
	GetActive(ctx context.Context, policyID string) (Policy, error)
	// ListActive returns every currently active policy, ordered by id.
	ListActive(ctx context.Context) ([]Policy, error)
	// ListVersions returns a policy's version history, newest first.
	ListVersions(ctx context.Context, policyID string) ([]PolicyVersion, error)
	// Archive transitions the active version to archived. ErrNotFound if there
	// is no active version.
	Archive(ctx context.Context, policyID, actor, reason string) error
}

type policyRepo struct {
	db       *sql.DB
	audit    AuditLogger
	sysState SystemStateRepository
}

// NewPolicyRepository returns a PolicyRepository backed by db, writing audit
// events through the given logger.
func NewPolicyRepository(db *sql.DB, auditLogger AuditLogger) PolicyRepository {
	return &policyRepo{db: db, audit: auditLogger, sysState: &systemStateRepo{db: db}}
}

const policyColumns = `policy_id, version, ir_json, ir_hash, status, created_at, created_by, change_note`

func (r *policyRepo) Save(ctx context.Context, irJSON []byte, actor, changeNote string) (Policy, error) {
	var p ir.Policy
	if err := json.Unmarshal(irJSON, &p); err != nil {
		return Policy{}, fmt.Errorf("policy: parse IR: %w", err)
	}
	if p.Metadata.ID == "" {
		return Policy{}, fmt.Errorf("policy: IR has empty metadata.id")
	}

	var saved Policy
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		saved, err = r.saveOnce(ctx, p.Metadata.ID, irJSON, actor, changeNote)
		if err == nil || !isUniqueViolation(err) {
			return saved, err
		}
	}
	return saved, err
}

func (r *policyRepo) saveOnce(ctx context.Context, policyID string, irJSON []byte, actor, changeNote string) (Policy, error) {
	hash := irHashOf(irJSON)
	var result Policy
	err := withTx(ctx, r.db, func(tx *sql.Tx) error {
		active, hadActive, err := scanPolicyTx(ctx, tx,
			`SELECT `+policyColumns+` FROM policy_versions WHERE policy_id = ? AND status = 'active'`, policyID)
		if err != nil {
			return err
		}
		if hadActive && active.IRHash == hash {
			// Idempotent: identical IR, no new version.
			result = active
			return nil
		}
		if hadActive {
			if _, err := tx.ExecContext(ctx,
				`UPDATE policy_versions SET status = 'archived' WHERE policy_id = ? AND status = 'active'`,
				policyID); err != nil {
				return fmt.Errorf("policy: archive previous: %w", err)
			}
		}

		var nextVersion int
		if err := tx.QueryRowContext(ctx,
			`SELECT COALESCE(MAX(version), 0) + 1 FROM policy_versions WHERE policy_id = ?`,
			policyID).Scan(&nextVersion); err != nil {
			return fmt.Errorf("policy: compute version: %w", err)
		}

		createdAt := time.Now().UTC()
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO policy_versions (`+policyColumns+`) VALUES (?, ?, ?, ?, 'active', ?, ?, ?)`,
			policyID, nextVersion, string(irJSON), hash, formatTS(createdAt), actor, nullString(changeNote)); err != nil {
			return fmt.Errorf("policy: insert version: %w", err)
		}

		if err := r.sysState.IncrementPolicyGenerationTx(ctx, tx); err != nil {
			return err
		}

		event := AuditEvent{
			EntityType: audit.EntityPolicy,
			EntityID:   policyID,
			Actor:      actor,
			OccurredAt: createdAt,
		}
		if hadActive {
			event.EventType = audit.EventPolicyUpdated
			event.Detail = audit.PolicyUpdatedDetail{
				FromVersion:    active.Version,
				ToVersion:      nextVersion,
				IRHash:         hash,
				PreviousIRHash: active.IRHash,
				ChangeNote:     changeNote,
			}
		} else {
			event.EventType = audit.EventPolicyCreated
			event.Detail = audit.PolicyCreatedDetail{
				Version:    nextVersion,
				IRHash:     hash,
				ChangeNote: changeNote,
			}
		}
		if err := r.audit.LogTx(ctx, tx, event); err != nil {
			return err
		}

		result = Policy{
			ID:         policyID,
			Version:    nextVersion,
			Status:     "active",
			IRJSON:     append([]byte(nil), irJSON...),
			IRHash:     hash,
			CreatedAt:  createdAt,
			CreatedBy:  actor,
			ChangeNote: changeNote,
		}
		return nil
	})
	return result, err
}

func (r *policyRepo) Get(ctx context.Context, policyID string, version int) (Policy, error) {
	p, found, err := scanPolicyRow(r.db.QueryRowContext(ctx,
		`SELECT `+policyColumns+` FROM policy_versions WHERE policy_id = ? AND version = ?`,
		policyID, version))
	if err != nil {
		return Policy{}, err
	}
	if !found {
		return Policy{}, ErrNotFound
	}
	return p, nil
}

func (r *policyRepo) GetActive(ctx context.Context, policyID string) (Policy, error) {
	p, found, err := scanPolicyRow(r.db.QueryRowContext(ctx,
		`SELECT `+policyColumns+` FROM policy_versions WHERE policy_id = ? AND status = 'active'`,
		policyID))
	if err != nil {
		return Policy{}, err
	}
	if !found {
		return Policy{}, ErrNotFound
	}
	return p, nil
}

func (r *policyRepo) ListActive(ctx context.Context) ([]Policy, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT `+policyColumns+` FROM policy_versions WHERE status = 'active' ORDER BY policy_id`)
	if err != nil {
		return nil, fmt.Errorf("policy: list active: %w", err)
	}
	defer rows.Close()

	var out []Policy
	for rows.Next() {
		p, err := scanPolicyCols(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (r *policyRepo) ListVersions(ctx context.Context, policyID string) ([]PolicyVersion, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT policy_id, version, status, ir_hash, created_at, created_by, change_note
		 FROM policy_versions WHERE policy_id = ? ORDER BY version DESC`, policyID)
	if err != nil {
		return nil, fmt.Errorf("policy: list versions: %w", err)
	}
	defer rows.Close()

	var out []PolicyVersion
	for rows.Next() {
		var (
			pv         PolicyVersion
			createdAt  string
			changeNote sql.NullString
		)
		if err := rows.Scan(&pv.PolicyID, &pv.Version, &pv.Status, &pv.IRHash,
			&createdAt, &pv.CreatedBy, &changeNote); err != nil {
			return nil, fmt.Errorf("policy: scan version: %w", err)
		}
		if pv.CreatedAt, err = parseTS(createdAt); err != nil {
			return nil, err
		}
		pv.ChangeNote = changeNote.String
		out = append(out, pv)
	}
	return out, rows.Err()
}

func (r *policyRepo) Archive(ctx context.Context, policyID, actor, reason string) error {
	return withTx(ctx, r.db, func(tx *sql.Tx) error {
		var version int
		err := tx.QueryRowContext(ctx,
			`SELECT version FROM policy_versions WHERE policy_id = ? AND status = 'active'`,
			policyID).Scan(&version)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("policy: archive lookup: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE policy_versions SET status = 'archived' WHERE policy_id = ? AND status = 'active'`,
			policyID); err != nil {
			return fmt.Errorf("policy: archive: %w", err)
		}
		if err := r.sysState.IncrementPolicyGenerationTx(ctx, tx); err != nil {
			return err
		}
		return r.audit.LogTx(ctx, tx, AuditEvent{
			EventType:  audit.EventPolicyArchived,
			EntityType: audit.EntityPolicy,
			EntityID:   policyID,
			Detail:     audit.PolicyArchivedDetail{Version: version, Reason: reason},
			Actor:      actor,
		})
	})
}

// --- scan helpers ------------------------------------------------------------

type rowScanner interface {
	Scan(dest ...interface{}) error
}

func scanPolicyCols(s rowScanner) (Policy, error) {
	var (
		p          Policy
		irJSON     string
		createdAt  string
		changeNote sql.NullString
	)
	if err := s.Scan(&p.ID, &p.Version, &irJSON, &p.IRHash, &p.Status,
		&createdAt, &p.CreatedBy, &changeNote); err != nil {
		return Policy{}, err
	}
	var err error
	if p.CreatedAt, err = parseTS(createdAt); err != nil {
		return Policy{}, err
	}
	p.IRJSON = []byte(irJSON)
	p.ChangeNote = changeNote.String
	return p, nil
}

func scanPolicyRow(row *sql.Row) (Policy, bool, error) {
	p, err := scanPolicyCols(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Policy{}, false, nil
	}
	if err != nil {
		return Policy{}, false, fmt.Errorf("policy: scan: %w", err)
	}
	return p, true, nil
}

func scanPolicyTx(ctx context.Context, tx *sql.Tx, query string, args ...interface{}) (Policy, bool, error) {
	return scanPolicyRow(tx.QueryRowContext(ctx, query, args...))
}

func irHashOf(irJSON []byte) string {
	sum := sha256.Sum256(irJSON)
	return hex.EncodeToString(sum[:])
}

// isUniqueViolation reports whether err looks like a primary-key/unique
// constraint violation across the supported drivers.
func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "unique constraint") ||
		strings.Contains(s, "constraint failed") ||
		strings.Contains(s, "duplicate key") ||
		strings.Contains(s, "duplicate entry")
}
