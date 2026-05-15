package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

const keyPolicyGeneration = "policy_generation"

// SystemStateRepository reads and bumps the cross-cutting counters in the
// system_state table.
type SystemStateRepository interface {
	// GetPolicyGeneration returns the current generation counter; the polling
	// loop uses it to detect policy changes.
	GetPolicyGeneration(ctx context.Context) (int64, error)
	// IncrementPolicyGenerationTx bumps the counter within an existing
	// transaction. Save/Archive in PolicyRepository call it.
	IncrementPolicyGenerationTx(ctx context.Context, tx *sql.Tx) error
}

type systemStateRepo struct {
	db *sql.DB
}

// NewSystemStateRepository returns a SystemStateRepository backed by db.
func NewSystemStateRepository(db *sql.DB) SystemStateRepository {
	return &systemStateRepo{db: db}
}

func (r *systemStateRepo) GetPolicyGeneration(ctx context.Context) (int64, error) {
	var v int64
	err := r.db.QueryRowContext(ctx,
		`SELECT value FROM system_state WHERE key = ?`, keyPolicyGeneration).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("system_state: get policy_generation: %w", err)
	}
	return v, nil
}

func (r *systemStateRepo) IncrementPolicyGenerationTx(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx,
		`UPDATE system_state SET value = value + 1 WHERE key = ?`, keyPolicyGeneration)
	if err != nil {
		return fmt.Errorf("system_state: increment policy_generation: %w", err)
	}
	return nil
}
