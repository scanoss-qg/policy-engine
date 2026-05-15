package evaluator

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage"
	"github.com/open-policy-agent/opa/v1/storage/inmem"

	"github.com/scanoss/policy-engine/internal/audit"
	"github.com/scanoss/policy-engine/internal/compiler"
	"github.com/scanoss/policy-engine/internal/ir"
)

// Reload re-fetches active policies, recompiles them, prepares their Rego
// queries, and atomically swaps the prepared set. A single policy that fails
// to compile or prepare is logged, audited (policy.compile_failed), and
// skipped; it does not abort the reload. A failure to list policies or load
// resolutions returns an error and leaves the previous state untouched.
//
// Reload is the externally-triggered entry point (API /reload, bootstrap). The
// first reload of an evaluator's life is audited with trigger "startup", later
// ones with "api"; the polling loop uses "polling".
func (e *evaluator) Reload(ctx context.Context) error {
	e.mu.RLock()
	first := e.lastReload.IsZero()
	e.mu.RUnlock()
	trigger := audit.TriggerAPI
	if first {
		trigger = audit.TriggerStartup
	}
	return e.reload(ctx, trigger)
}

func (e *evaluator) reload(ctx context.Context, trigger string) error {
	start := time.Now()
	e.audit(ctx, audit.EventEvaluatorReloadStarted, audit.EntityEvaluator, "evaluator",
		audit.ReloadStartedDetail{Trigger: trigger})

	fail := func(err error) error {
		e.audit(ctx, audit.EventEvaluatorReloadFailed, audit.EntityEvaluator, "evaluator",
			audit.ReloadFailedDetail{Trigger: trigger, Error: err.Error()})
		return err
	}

	generation, err := e.repo.GetPolicyGeneration(ctx)
	if err != nil {
		return fail(fmt.Errorf("reload: policy generation: %w", err))
	}
	policies, err := e.repo.ListActive(ctx)
	if err != nil {
		return fail(fmt.Errorf("reload: list active policies: %w", err))
	}
	data, err := e.resolutions.Load(ctx)
	if err != nil {
		return fail(fmt.Errorf("reload: load resolutions: %w", err))
	}

	// Build the new prepared set outside the lock.
	store := inmem.NewFromObject(map[string]interface{}(data))
	newPrepared := make(map[string]preparedPolicy, len(policies))
	skipped := 0
	for i := range policies {
		p := policies[i]
		regoSrc, err := compiler.Compile(&p)
		if err != nil {
			e.compileFailed(ctx, p, err)
			skipped++
			continue
		}
		query, err := e.prepareQuery(ctx, regoSrc, store)
		if err != nil {
			e.compileFailed(ctx, p, err)
			skipped++
			continue
		}
		newPrepared[p.Metadata.ID] = preparedPolicy{policy: p, query: query}
	}

	// Brief critical section: swap.
	e.mu.Lock()
	e.prepared = newPrepared
	e.lastReload = time.Now()
	e.lastReloadDurationMS = time.Since(start).Milliseconds()
	e.lastGeneration = generation
	e.mu.Unlock()

	durationMS := time.Since(start).Milliseconds()
	e.logger.Info("reload complete",
		"trigger", trigger, "loaded", len(newPrepared),
		"skipped", skipped, "generation", generation, "duration_ms", durationMS)
	e.audit(ctx, audit.EventEvaluatorReloadCompleted, audit.EntityEvaluator, "evaluator",
		audit.ReloadCompletedDetail{
			Trigger:         trigger,
			PoliciesLoaded:  len(newPrepared),
			PoliciesSkipped: skipped,
			DurationMS:      durationMS,
		})
	return nil
}

// compileFailed logs and audits a policy that could not be compiled or prepared.
func (e *evaluator) compileFailed(ctx context.Context, p ir.Policy, err error) {
	e.logger.Error("reload: policy skipped", "policy_id", p.Metadata.ID, "err", err)
	e.audit(ctx, audit.EventPolicyCompileFailed, audit.EntityPolicy, p.Metadata.ID,
		audit.PolicyCompileFailedDetail{Version: p.Metadata.Version, Error: err.Error()})
}

// prepareQuery compiles a single Rego module into a prepared query targeting
// that policy's violations rule. The store carries the resolution data shared
// across all policies in this reload.
func (e *evaluator) prepareQuery(ctx context.Context, regoSrc string, store storage.Store) (rego.PreparedEvalQuery, error) {
	pkg := packagePath(regoSrc)
	if pkg == "" {
		return rego.PreparedEvalQuery{}, fmt.Errorf("could not determine package from compiled module")
	}
	opts := []func(*rego.Rego){
		rego.Query("data." + pkg + ".violations"),
		rego.Module("policy.rego", regoSrc),
		rego.Store(store),
	}
	opts = append(opts, e.regoOptions...)
	return rego.New(opts...).PrepareForEval(ctx)
}

// packagePath extracts the dotted package path from a compiled Rego module
// (e.g. "policies.pol_lic_001"). Reading it from the module guarantees the
// evaluator's query target agrees with whatever the compiler emitted.
func packagePath(regoModule string) string {
	for _, line := range strings.Split(regoModule, "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "package "); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// Start launches the background polling and override-expiration loops. Each
// loop is skipped when its interval is 0.
func (e *evaluator) Start(ctx context.Context) {
	if e.pollInterval > 0 {
		e.wg.Add(1)
		go e.pollLoop(ctx)
	}
	if e.expireInterval > 0 {
		e.wg.Add(1)
		go e.expireLoop(ctx)
	}
}

// Stop terminates the background loops and waits for them to exit. Safe to
// call multiple times. In-flight Evaluate calls are not affected.
func (e *evaluator) Stop() {
	e.stopOnce.Do(func() { close(e.stopCh) })
	e.wg.Wait()
}

// pollLoop triggers a reload whenever the policy generation changes (M4 in
// 10-policy-lifecycle.md).
func (e *evaluator) pollLoop(ctx context.Context) {
	defer e.wg.Done()
	ticker := time.NewTicker(e.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			current, err := e.repo.GetPolicyGeneration(ctx)
			if err != nil {
				e.logger.Error("poll: generation check failed", "err", err)
				continue
			}
			e.mu.RLock()
			last := e.lastGeneration
			e.mu.RUnlock()
			if current == last {
				continue
			}
			if err := e.reload(ctx, audit.TriggerPolling); err != nil {
				e.logger.Error("poll: scheduled reload failed", "err", err)
			}
		case <-e.stopCh:
			return
		case <-ctx.Done():
			return
		}
	}
}

// expireLoop transitions overdue overrides to the expired state on a fixed
// cadence, independent of the policy polling loop.
func (e *evaluator) expireLoop(ctx context.Context) {
	defer e.wg.Done()
	ticker := time.NewTicker(e.expireInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			n, err := e.overrideRepo.ExpireDue(ctx, time.Now().UTC())
			if err != nil {
				e.logger.Error("expire overrides failed", "err", err)
				continue
			}
			if n > 0 {
				e.logger.Info("overrides expired", "count", n)
			}
		case <-e.stopCh:
			return
		case <-ctx.Done():
			return
		}
	}
}
