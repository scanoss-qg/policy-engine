package storage

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/scanoss/policy-engine/internal/audit"
	"github.com/scanoss/policy-engine/internal/evaluator"
)

const (
	defaultViolationLimit = 50
	maxViolationLimit     = 500
)

// ViolationRepository persists and queries violations.
type ViolationRepository interface {
	// SaveBatch persists a batch of violations atomically.
	SaveBatch(ctx context.Context, violations []evaluator.Violation, projectID string) error
	// Get returns a violation by id. ErrNotFound if it does not exist.
	Get(ctx context.Context, id string) (Violation, error)
	// List returns violations matching the filter with cursor-based pagination.
	// It returns the page, an opaque next-page cursor ("" when exhausted), and
	// the total count of matching rows.
	List(ctx context.Context, filter ViolationFilter) ([]Violation, string, int, error)
	// SetState transitions a violation's state, writing an audit event in the
	// same transaction.
	SetState(ctx context.Context, id, newState, actor, reason string) error
}

type violationRepo struct {
	db    *sql.DB
	audit AuditLogger
}

// NewViolationRepository returns a ViolationRepository backed by db.
func NewViolationRepository(db *sql.DB, auditLogger AuditLogger) ViolationRepository {
	return &violationRepo{db: db, audit: auditLogger}
}

const violationColumns = `id, policy_id, policy_version, severity, component_name, component_version,
	component_purl, project_id, evidence_json, evaluated_at, input_hash, state,
	original_severity, override_id, override_action`

func (r *violationRepo) SaveBatch(ctx context.Context, violations []evaluator.Violation, projectID string) error {
	if len(violations) == 0 {
		return nil
	}
	return withTx(ctx, r.db, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx,
			`INSERT INTO violations (`+violationColumns+`)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return fmt.Errorf("violation: prepare insert: %w", err)
		}
		defer stmt.Close()

		for _, v := range violations {
			evidence, err := json.Marshal(v.Evidence)
			if err != nil {
				return fmt.Errorf("violation: marshal evidence: %w", err)
			}
			var origSev string
			if v.OriginalSeverity != nil {
				origSev = string(*v.OriginalSeverity)
			}
			if _, err := stmt.ExecContext(ctx,
				v.ID, v.PolicyID, v.PolicyVersion, string(v.Severity),
				v.Component.Name, v.Component.Version, nullString(v.Component.Purl),
				nullString(projectID), string(evidence), formatTS(v.EvaluatedAt),
				nullString(v.InputHash), "open",
				nullString(origSev), nullString(v.OverrideID), nullString(v.OverrideAction),
			); err != nil {
				return fmt.Errorf("violation: insert %s: %w", v.ID, err)
			}
		}
		return nil
	})
}

func (r *violationRepo) Get(ctx context.Context, id string) (Violation, error) {
	v, found, err := scanViolationRow(r.db.QueryRowContext(ctx,
		`SELECT `+violationColumns+` FROM violations WHERE id = ?`, id))
	if err != nil {
		return Violation{}, err
	}
	if !found {
		return Violation{}, ErrNotFound
	}
	return v, nil
}

func (r *violationRepo) List(ctx context.Context, filter ViolationFilter) ([]Violation, string, int, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = defaultViolationLimit
	}
	if limit > maxViolationLimit {
		limit = maxViolationLimit
	}

	where, args := violationWhere(filter)

	var total int
	if err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM violations`+where, args...).Scan(&total); err != nil {
		return nil, "", 0, fmt.Errorf("violation: count: %w", err)
	}

	pageWhere, pageArgs := where, append([]interface{}(nil), args...)
	if filter.Cursor != "" {
		ct, cid, err := decodeCursor(filter.Cursor)
		if err != nil {
			return nil, "", 0, fmt.Errorf("violation: bad cursor: %w", err)
		}
		clause := `evaluated_at < ? OR (evaluated_at = ? AND id < ?)`
		if pageWhere == "" {
			pageWhere = " WHERE (" + clause + ")"
		} else {
			pageWhere += " AND (" + clause + ")"
		}
		pageArgs = append(pageArgs, ct, ct, cid)
	}

	rows, err := r.db.QueryContext(ctx,
		`SELECT `+violationColumns+` FROM violations`+pageWhere+
			` ORDER BY evaluated_at DESC, id DESC LIMIT ?`,
		append(pageArgs, limit+1)...)
	if err != nil {
		return nil, "", 0, fmt.Errorf("violation: list: %w", err)
	}
	defer rows.Close()

	var page []Violation
	for rows.Next() {
		v, err := scanViolationCols(rows)
		if err != nil {
			return nil, "", 0, err
		}
		page = append(page, v)
	}
	if err := rows.Err(); err != nil {
		return nil, "", 0, err
	}

	next := ""
	if len(page) > limit {
		last := page[limit-1]
		next = encodeCursor(formatTS(last.EvaluatedAt), last.ID)
		page = page[:limit]
	}
	return page, next, total, nil
}

func (r *violationRepo) SetState(ctx context.Context, id, newState, actor, reason string) error {
	if newState != "suppressed" && newState != "resolved" {
		return fmt.Errorf("%w: target state %q", ErrInvalidStateTransition, newState)
	}
	return withTx(ctx, r.db, func(tx *sql.Tx) error {
		var current, policyID, componentName, componentVersion string
		err := tx.QueryRowContext(ctx,
			`SELECT state, policy_id, component_name, component_version FROM violations WHERE id = ?`, id).
			Scan(&current, &policyID, &componentName, &componentVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("violation: read state: %w", err)
		}
		if current == "resolved" || current == newState {
			return fmt.Errorf("%w: %s -> %s", ErrInvalidStateTransition, current, newState)
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE violations SET state = ? WHERE id = ?`, newState, id); err != nil {
			return fmt.Errorf("violation: update state: %w", err)
		}

		eventType := audit.EventViolationSuppressed
		if newState == "resolved" {
			eventType = audit.EventViolationResolved
		}
		return r.audit.LogTx(ctx, tx, AuditEvent{
			EventType:  eventType,
			EntityType: audit.EntityViolation,
			EntityID:   id,
			Detail: audit.ViolationStateDetail{
				PolicyID:         policyID,
				ComponentName:    componentName,
				ComponentVersion: componentVersion,
				Reason:           reason,
			},
			Actor: actor,
		})
	})
}

// --- query building & scanning -----------------------------------------------

func violationWhere(f ViolationFilter) (string, []interface{}) {
	var conds []string
	var args []interface{}
	if f.PolicyID != "" {
		conds = append(conds, "policy_id = ?")
		args = append(args, f.PolicyID)
	}
	if f.ProjectID != "" {
		conds = append(conds, "project_id = ?")
		args = append(args, f.ProjectID)
	}
	if f.State != "" {
		conds = append(conds, "state = ?")
		args = append(args, f.State)
	}
	if f.Severity != "" {
		conds = append(conds, "severity = ?")
		args = append(args, f.Severity)
	}
	if f.Since != nil {
		conds = append(conds, "evaluated_at >= ?")
		args = append(args, formatTS(*f.Since))
	}
	if f.Until != nil {
		conds = append(conds, "evaluated_at <= ?")
		args = append(args, formatTS(*f.Until))
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func scanViolationCols(s rowScanner) (Violation, error) {
	var (
		v          Violation
		purl       sql.NullString
		projectID  sql.NullString
		evidence   string
		evaluated  string
		inputHash  sql.NullString
		origSev    sql.NullString
		overrideID sql.NullString
		overrideAc sql.NullString
	)
	if err := s.Scan(&v.ID, &v.PolicyID, &v.PolicyVersion, &v.Severity,
		&v.ComponentName, &v.ComponentVersion, &purl, &projectID, &evidence,
		&evaluated, &inputHash, &v.State, &origSev, &overrideID, &overrideAc); err != nil {
		return Violation{}, err
	}
	var err error
	if v.EvaluatedAt, err = parseTS(evaluated); err != nil {
		return Violation{}, err
	}
	v.ComponentPurl = purl.String
	v.ProjectID = projectID.String
	v.EvidenceJSON = []byte(evidence)
	v.InputHash = inputHash.String
	v.OriginalSeverity = origSev.String
	v.OverrideID = overrideID.String
	v.OverrideAction = overrideAc.String
	return v, nil
}

func scanViolationRow(row *sql.Row) (Violation, bool, error) {
	v, err := scanViolationCols(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Violation{}, false, nil
	}
	if err != nil {
		return Violation{}, false, fmt.Errorf("violation: scan: %w", err)
	}
	return v, true, nil
}

// --- cursor ------------------------------------------------------------------

type pageCursor struct {
	EvaluatedAt string `json:"t"`
	ID          string `json:"id"`
}

func encodeCursor(evaluatedAt, id string) string {
	b, _ := json.Marshal(pageCursor{EvaluatedAt: evaluatedAt, ID: id})
	return base64.URLEncoding.EncodeToString(b)
}

func decodeCursor(s string) (evaluatedAt, id string, err error) {
	b, err := base64.URLEncoding.DecodeString(s)
	if err != nil {
		return "", "", err
	}
	var c pageCursor
	if err := json.Unmarshal(b, &c); err != nil {
		return "", "", err
	}
	return c.EvaluatedAt, c.ID, nil
}
