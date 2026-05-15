package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/scanoss/policy-engine/internal/audit"
)

// AuditLogger appends events to the audit log. It has no Update or Delete: the
// audit log is append-only by code convention (see spec/08-storage-model.md).
type AuditLogger interface {
	// Log writes an audit event in its own transaction.
	Log(ctx context.Context, event AuditEvent) error
	// LogTx writes within an existing transaction; the caller commits.
	LogTx(ctx context.Context, tx *sql.Tx, event AuditEvent) error
}

type auditLogger struct {
	db *sql.DB
}

// NewAuditLogger returns an AuditLogger backed by db.
func NewAuditLogger(db *sql.DB) AuditLogger {
	return &auditLogger{db: db}
}

func (a *auditLogger) Log(ctx context.Context, event AuditEvent) error {
	return withTx(ctx, a.db, func(tx *sql.Tx) error {
		return a.LogTx(ctx, tx, event)
	})
}

func (a *auditLogger) LogTx(ctx context.Context, tx *sql.Tx, event AuditEvent) error {
	if !audit.IsValidEventType(event.EventType) {
		return fmt.Errorf("audit: unknown event_type %q (not in the closed catalog)", event.EventType)
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}
	var detail sql.NullString
	if event.Detail != nil {
		b, err := json.Marshal(event.Detail)
		if err != nil {
			return fmt.Errorf("audit: marshal detail: %w", err)
		}
		detail = sql.NullString{String: string(b), Valid: true}
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO audit_log (id, event_type, entity_type, entity_id, detail_json, actor, occurred_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		newULID(), event.EventType, event.EntityType, event.EntityID,
		detail, event.Actor, formatTS(event.OccurredAt))
	if err != nil {
		return fmt.Errorf("audit: insert: %w", err)
	}
	return nil
}

// AuditRecord is a persisted audit-log row, as returned by AuditReader.
type AuditRecord struct {
	ID         string
	EventType  string
	EntityType string
	EntityID   string
	DetailJSON []byte // raw JSON, may be nil
	Actor      string
	OccurredAt time.Time
}

// AuditFilter is the filter/pagination parameters for AuditReader.ListAuditEvents.
type AuditFilter struct {
	EventType  string
	EntityType string
	EntityID   string
	Actor      string
	Since      *time.Time
	Until      *time.Time
	Limit      int
	Cursor     string
}

// AuditReader reads the audit log. The log has no mutation methods by design
// (see AuditLogger); reads support the GET /audit endpoints.
type AuditReader interface {
	ListAuditEvents(ctx context.Context, f AuditFilter) ([]AuditRecord, string, error)
	GetAuditEvent(ctx context.Context, id string) (AuditRecord, error)
}

// NewAuditReader returns an AuditReader backed by db. It is the same concrete
// type as NewAuditLogger; the two interfaces are split only to keep writes and
// reads visibly separate.
func NewAuditReader(db *sql.DB) AuditReader {
	return &auditLogger{db: db}
}

const auditColumns = `id, event_type, entity_type, entity_id, detail_json, actor, occurred_at`

func (a *auditLogger) ListAuditEvents(ctx context.Context, f AuditFilter) ([]AuditRecord, string, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = defaultViolationLimit
	}
	if limit > maxViolationLimit {
		limit = maxViolationLimit
	}

	var conds []string
	var args []interface{}
	add := func(cond string, val interface{}) {
		conds = append(conds, cond)
		args = append(args, val)
	}
	if f.EventType != "" {
		add("event_type = ?", f.EventType)
	}
	if f.EntityType != "" {
		add("entity_type = ?", f.EntityType)
	}
	if f.EntityID != "" {
		add("entity_id = ?", f.EntityID)
	}
	if f.Actor != "" {
		add("actor = ?", f.Actor)
	}
	if f.Since != nil {
		add("occurred_at >= ?", formatTS(*f.Since))
	}
	if f.Until != nil {
		add("occurred_at <= ?", formatTS(*f.Until))
	}
	if f.Cursor != "" {
		ct, cid, err := decodeCursor(f.Cursor)
		if err != nil {
			return nil, "", fmt.Errorf("audit: bad cursor: %w", err)
		}
		conds = append(conds, "(occurred_at < ? OR (occurred_at = ? AND id < ?))")
		args = append(args, ct, ct, cid)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}

	rows, err := a.db.QueryContext(ctx,
		`SELECT `+auditColumns+` FROM audit_log`+where+
			` ORDER BY occurred_at DESC, id DESC LIMIT ?`,
		append(args, limit+1)...)
	if err != nil {
		return nil, "", fmt.Errorf("audit: list: %w", err)
	}
	defer rows.Close()

	var out []AuditRecord
	for rows.Next() {
		rec, err := scanAuditCols(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}

	next := ""
	if len(out) > limit {
		last := out[limit-1]
		next = encodeCursor(formatTS(last.OccurredAt), last.ID)
		out = out[:limit]
	}
	return out, next, nil
}

func (a *auditLogger) GetAuditEvent(ctx context.Context, id string) (AuditRecord, error) {
	rec, err := scanAuditCols(a.db.QueryRowContext(ctx,
		`SELECT `+auditColumns+` FROM audit_log WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return AuditRecord{}, ErrNotFound
	}
	if err != nil {
		return AuditRecord{}, fmt.Errorf("audit: get: %w", err)
	}
	return rec, nil
}

func scanAuditCols(s rowScanner) (AuditRecord, error) {
	var (
		rec        AuditRecord
		detail     sql.NullString
		occurredAt string
	)
	if err := s.Scan(&rec.ID, &rec.EventType, &rec.EntityType, &rec.EntityID,
		&detail, &rec.Actor, &occurredAt); err != nil {
		return AuditRecord{}, err
	}
	var err error
	if rec.OccurredAt, err = parseTS(occurredAt); err != nil {
		return AuditRecord{}, err
	}
	if detail.Valid {
		rec.DetailJSON = []byte(detail.String)
	}
	return rec, nil
}
