// Package storage holds the database schema, repository interfaces, and their
// database/sql implementations. All SQL is a portable subset that runs on
// SQLite, MySQL 8+, and PostgreSQL 13+ (see spec/08-storage-model.md).
package storage

import (
	"errors"
	"time"
)

// Sentinel errors returned by the repositories.
var (
	ErrNotFound               = errors.New("storage: not found")
	ErrPolicyIDConflict       = errors.New("storage: policy id already exists")
	ErrOverrideExists         = errors.New("storage: active override already exists for policy/project")
	ErrInvalidStateTransition = errors.New("storage: invalid state transition")
)

// Policy is a full persisted policy version, including the IR JSON.
type Policy struct {
	ID         string
	Version    int
	Status     string // 'draft' | 'active' | 'archived'
	IRJSON     []byte
	IRHash     string // sha256 hex
	CreatedAt  time.Time
	CreatedBy  string
	ChangeNote string
}

// PolicyVersion is a policy version's metadata without the IR JSON, for
// version-history listings.
type PolicyVersion struct {
	PolicyID   string
	Version    int
	Status     string
	IRHash     string
	CreatedAt  time.Time
	CreatedBy  string
	ChangeNote string
}

// Violation is the persisted form of an evaluator.Violation.
type Violation struct {
	ID               string
	PolicyID         string
	PolicyVersion    int
	Severity         string
	ComponentName    string
	ComponentVersion string
	ComponentPurl    string
	ProjectID        string
	EvidenceJSON     []byte
	EvaluatedAt      time.Time
	InputHash        string
	State            string // 'open' | 'suppressed' | 'resolved'
	OriginalSeverity string
	OverrideID       string
	OverrideAction   string
}

// ViolationFilter is the filter/pagination parameters for ViolationRepository.List.
type ViolationFilter struct {
	PolicyID  string
	ProjectID string
	State     string
	Severity  string
	Since     *time.Time
	Until     *time.Time
	Limit     int
	Cursor    string
}

// Override is the persisted form of a project-level policy override.
type Override struct {
	ID                    string
	PolicyID              string
	ProjectID             string
	Action                string // 'change_severity' | 'disable'
	NewSeverity           *string
	Justification         string
	CreatedBy             string
	CreatedAt             time.Time
	CreatedAgainstVersion int
	ApprovedBy            string
	ApprovedAt            *time.Time
	State                 string // 'active' | 'expired' | 'revoked'
	ExpiresAt             *time.Time
	RevokedBy             string
	RevokedAt             *time.Time
	RevokeReason          string
}

// AuditEvent is one row of the audit log.
type AuditEvent struct {
	EventType  string
	EntityType string
	EntityID   string
	Detail     interface{} // serialized to JSON; schema per event type
	Actor      string
	OccurredAt time.Time // if zero, set to now (UTC) at write time
}
