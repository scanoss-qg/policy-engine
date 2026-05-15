// Package evaluator is the public API of the policy engine runtime: it loads
// compiled policies, evaluates inputs against them, and emits violations.
package evaluator

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/scanoss/policy-engine/internal/input"
	"github.com/scanoss/policy-engine/internal/ir"
	"github.com/scanoss/policy-engine/internal/resolutions"
)

// Severity is the violation severity, aliased from the IR so the two stay in
// lockstep.
type Severity = ir.Severity

// ComponentRef identifies the component a violation is about. It is a struct
// (not a string) because consumers frequently group and filter by component;
// its fields mirror the denormalized columns of the violations table.
type ComponentRef struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Purl    string `json:"purl,omitempty"`
}

// Violation is the artifact emitted by the evaluator. UI, API, audit and
// notifications all read this shape.
type Violation struct {
	// Identity.
	ID            string `json:"id"` // ULID, new per emission
	PolicyID      string `json:"policyId"`
	PolicyVersion int    `json:"policyVersion"`

	// Classification.
	Severity Severity `json:"severity"`

	// Subject.
	Component ComponentRef `json:"component"`

	// Evidence, keyed by IR subject paths.
	Evidence map[string]interface{} `json:"evidence"`

	// Provenance.
	EvaluatedAt time.Time `json:"evaluatedAt"`
	InputHash   string    `json:"inputHash,omitempty"`

	// Override info, populated only when an override modified this violation.
	OriginalSeverity *Severity `json:"originalSeverity,omitempty"`
	OverrideID       string    `json:"overrideId,omitempty"`
	OverrideAction   string    `json:"overrideAction,omitempty"`
}

// EvaluationResult is the output of a single Evaluate call.
type EvaluationResult struct {
	Violations []Violation `json:"violations"`
	// DisabledByOverride holds violations dropped by a disable override. They
	// are NOT in Violations and are surfaced only when the caller asks for
	// them (see the /evaluate?includeDisabled=true API option).
	DisabledByOverride []Violation     `json:"disabledByOverride,omitempty"`
	Skipped            []SkippedPolicy `json:"skipped,omitempty"`
	InputHash          string          `json:"inputHash,omitempty"`
	Stats              EvalStats       `json:"stats"`
}

// SkippedPolicy records a policy that could not contribute to a result because
// it failed at runtime. It is not an error: the rest of the evaluation stands.
type SkippedPolicy struct {
	PolicyID string `json:"policyId"`
	Reason   string `json:"reason"` // "runtime_error" | "malformed_output"
	Detail   string `json:"detail"`
}

// EvalStats summarizes one Evaluate call.
type EvalStats struct {
	DurationMS      int64 `json:"durationMs"`
	PoliciesRun     int   `json:"policiesRun"`
	PoliciesSkipped int   `json:"policiesSkipped"`
	ComponentsIn    int   `json:"componentsIn"`
	ViolationsOut   int   `json:"violationsOut"`
}

// Stats are cumulative runtime metrics for the evaluator.
type Stats struct {
	LoadedPolicies       int
	LastReload           time.Time
	LastReloadDurationMS int64
	TotalEvaluations     int64
	TotalViolations      int64
}

// Evaluator is the public runtime interface.
type Evaluator interface {
	// Evaluate runs all loaded policies against the input and returns
	// violations. It errors only if evaluation itself fails (e.g. the override
	// lookup); per-policy runtime errors land in Result.Skipped.
	Evaluate(ctx context.Context, in input.EvaluationInput) (EvaluationResult, error)

	// Reload re-fetches policies, recompiles them, and atomically swaps the
	// prepared query set. Safe to call while Evaluate is in flight.
	Reload(ctx context.Context) error

	// Start begins the background polling and override-expiration loops.
	Start(ctx context.Context)

	// Stop terminates the background loops. Safe to call multiple times.
	Stop()

	// Stats returns cumulative runtime metrics.
	Stats() Stats
}

// PolicyRepository is the policy-side dependency of the evaluator. It is
// defined here (the consumer) per Go convention; storage provides the
// implementation. GetPolicyGeneration backs the polling loop's change
// detection (see 10-policy-lifecycle.md).
type PolicyRepository interface {
	ListActive(ctx context.Context) ([]ir.Policy, error)
	GetPolicyGeneration(ctx context.Context) (int64, error)
}

// OverrideRepository is the override-side dependency of the evaluator.
type OverrideRepository interface {
	ListActiveForProject(ctx context.Context, projectID string) ([]Override, error)
	ExpireDue(ctx context.Context, now time.Time) (int, error)
}

// ResolutionStore loads reference data for OPA. It is satisfied by
// resolutions.FileStore and resolutions.EmbeddedStore.
type ResolutionStore = resolutions.ResolutionStore

// AuditEvent is the minimal audit payload the evaluator emits for its
// background work. The storage adapter (storage.NewEvaluatorAuditSink)
// converts it to a storage.AuditEvent.
type AuditEvent struct {
	EventType  string
	EntityType string
	EntityID   string
	Detail     interface{}
	Actor      string
}

// AuditSink receives audit events from the evaluator's reload path (reload
// lifecycle and per-policy compile failures). It is optional; without one,
// audit emission is a no-op.
type AuditSink interface {
	Log(ctx context.Context, event AuditEvent) error
}

// preparedPolicy bundles a policy with its compiled, prepared Rego query.
type preparedPolicy struct {
	policy ir.Policy
	query  rego.PreparedEvalQuery
}

// config holds constructor options.
type config struct {
	logger         *slog.Logger
	pollInterval   time.Duration
	expireInterval time.Duration
	regoOptions    []func(*rego.Rego)
	auditSink      AuditSink
}

// Option configures the evaluator at construction time.
type Option func(*config)

// WithLogger sets the structured logger. Default: slog.Default().
func WithLogger(logger *slog.Logger) Option {
	return func(c *config) { c.logger = logger }
}

// WithPollInterval sets the policy-generation polling interval. 0 disables
// polling. Default: 5s.
func WithPollInterval(d time.Duration) Option {
	return func(c *config) { c.pollInterval = d }
}

// WithExpireInterval sets the override-expiration interval. 0 disables the
// expiration loop. Default: 60s.
func WithExpireInterval(d time.Duration) Option {
	return func(c *config) { c.expireInterval = d }
}

// WithRegoOptions appends extra options to every prepared Rego query.
func WithRegoOptions(opts ...func(*rego.Rego)) Option {
	return func(c *config) { c.regoOptions = append(c.regoOptions, opts...) }
}

// WithAuditSink sets the sink for evaluator-emitted audit events (reload
// lifecycle, policy.compile_failed). When unset, the evaluator emits nothing.
func WithAuditSink(sink AuditSink) Option {
	return func(c *config) { c.auditSink = sink }
}

// evaluator is the concrete Evaluator.
type evaluator struct {
	repo         PolicyRepository
	resolutions  ResolutionStore
	overrideRepo OverrideRepository

	logger         *slog.Logger
	pollInterval   time.Duration
	expireInterval time.Duration
	regoOptions    []func(*rego.Rego)
	auditSink      AuditSink

	mu                   sync.RWMutex
	prepared             map[string]preparedPolicy // keyed by policy ID
	lastReload           time.Time
	lastReloadDurationMS int64
	lastGeneration       int64

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup

	totalEvaluations int64 // atomic
	totalViolations  int64 // atomic
}

// New constructs an Evaluator. It is cheap and side-effect-free: it does NOT
// access the database or the resolution store. Call Reload to load policies.
func New(repo PolicyRepository, res ResolutionStore, overrides OverrideRepository, opts ...Option) (Evaluator, error) {
	if repo == nil || res == nil || overrides == nil {
		return nil, fmt.Errorf("evaluator: repo, resolutions and overrides are all required")
	}
	cfg := config{
		logger:         slog.Default(),
		pollInterval:   5 * time.Second,
		expireInterval: 60 * time.Second,
	}
	for _, o := range opts {
		o(&cfg)
	}
	return &evaluator{
		repo:           repo,
		resolutions:    res,
		overrideRepo:   overrides,
		logger:         cfg.logger,
		pollInterval:   cfg.pollInterval,
		expireInterval: cfg.expireInterval,
		regoOptions:    cfg.regoOptions,
		auditSink:      cfg.auditSink,
		prepared:       make(map[string]preparedPolicy),
		stopCh:         make(chan struct{}),
	}, nil
}

// audit emits an event through the optional sink. With no sink it is a no-op;
// a sink failure is logged, never propagated (audit is best-effort here).
func (e *evaluator) audit(ctx context.Context, eventType, entityType, entityID string, detail interface{}) {
	if e.auditSink == nil {
		return
	}
	if err := e.auditSink.Log(ctx, AuditEvent{
		EventType:  eventType,
		EntityType: entityType,
		EntityID:   entityID,
		Detail:     detail,
		Actor:      "system",
	}); err != nil {
		e.logger.Error("evaluator: audit log failed", "event_type", eventType, "err", err)
	}
}

// Stats returns cumulative runtime metrics.
func (e *evaluator) Stats() Stats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return Stats{
		LoadedPolicies:       len(e.prepared),
		LastReload:           e.lastReload,
		LastReloadDurationMS: e.lastReloadDurationMS,
		TotalEvaluations:     atomic.LoadInt64(&e.totalEvaluations),
		TotalViolations:      atomic.LoadInt64(&e.totalViolations),
	}
}
