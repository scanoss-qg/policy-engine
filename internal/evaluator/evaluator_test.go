package evaluator

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scanoss/policy-engine/internal/audit"
	"github.com/scanoss/policy-engine/internal/input"
	"github.com/scanoss/policy-engine/internal/ir"
	"github.com/scanoss/policy-engine/internal/resolutions"
)

// --- Test doubles ------------------------------------------------------------

type mockPolicyRepo struct {
	mu         sync.Mutex
	policies   []ir.Policy
	generation int64
	listErr    error
	genErr     error
	listCalls  int
	genCalls   int
}

func (m *mockPolicyRepo) ListActive(context.Context) ([]ir.Policy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listCalls++
	return m.policies, m.listErr
}

func (m *mockPolicyRepo) GetPolicyGeneration(context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.genCalls++
	return m.generation, m.genErr
}

func (m *mockPolicyRepo) calls() (list, gen int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listCalls, m.genCalls
}

func (m *mockPolicyRepo) setListErr(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listErr = err
}

func (m *mockPolicyRepo) setGeneration(g int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.generation = g
}

type mockResolutionStore struct {
	mu      sync.Mutex
	data    resolutions.Data
	loadErr error
	calls   int
}

func (m *mockResolutionStore) Load(context.Context) (resolutions.Data, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	return m.data, m.loadErr
}

func (m *mockResolutionStore) setLoadErr(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadErr = err
}

func (m *mockResolutionStore) loadCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

type mockOverrideRepo struct {
	overrides   []Override
	listErr     error
	expired     int
	expireErr   error
	expireCalls int32 // atomic
}

func (m *mockOverrideRepo) ListActiveForProject(context.Context, string) ([]Override, error) {
	return m.overrides, m.listErr
}

func (m *mockOverrideRepo) ExpireDue(context.Context, time.Time) (int, error) {
	atomic.AddInt32(&m.expireCalls, 1)
	return m.expired, m.expireErr
}

// recordingAuditSink captures every audit event the evaluator emits.
type recordingAuditSink struct {
	mu     sync.Mutex
	events []AuditEvent
}

func (s *recordingAuditSink) Log(_ context.Context, e AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
	return nil
}

func (s *recordingAuditSink) eventTypes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.events))
	for i, e := range s.events {
		out[i] = e.EventType
	}
	return out
}

func containsStr(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

// --- Test helpers ------------------------------------------------------------

const (
	licensePolicyPath = "../../testdata/policy_license.json"
	crossedPolicyPath = "../../testdata/policy_crossed.json"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func loadIRPolicy(t *testing.T, path string) ir.Policy {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var p ir.Policy
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return p
}

func testResolutions() resolutions.Data {
	return resolutions.Data{
		"osadl_matrix": map[string]interface{}{
			"GPL-2.0-only": map[string]interface{}{"Apache-2.0": "No"},
		},
		"nist_insecure_algorithms": map[string]interface{}{
			"algorithms": []interface{}{"MD5", "SHA1", "DES", "RC4"},
		},
	}
}

// triggeringInput fires policy_license: a GPL-2.0-only project with an
// Apache-2.0 component (incompatible per testResolutions).
func triggeringInput() input.EvaluationInput {
	return input.EvaluationInput{
		Project: input.Project{ID: "proj-1", Name: "svc", Licenses: []string{"GPL-2.0-only"}},
		Components: []input.Component{
			{Name: "log4j-core", Version: "2.14.1", Purl: "pkg:maven/log4j@2.14.1", Licenses: []string{"Apache-2.0"}},
		},
	}
}

func newTestEvaluator(t *testing.T, repo PolicyRepository, res ResolutionStore, ovr OverrideRepository, opts ...Option) Evaluator {
	t.Helper()
	ev, err := New(repo, res, ovr, append([]Option{WithLogger(discardLogger())}, opts...)...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return ev
}

func mustReload(t *testing.T, ev Evaluator) {
	t.Helper()
	if err := ev.Reload(context.Background()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
}

// --- ULID identity -----------------------------------------------------------

func TestNewViolationID_UniqueAndTimeOrdered(t *testing.T) {
	const n = 1000
	ids := make([]string, n)
	seen := make(map[string]bool, n)
	for i := range ids {
		id := newViolationID()
		if seen[id] {
			t.Fatalf("duplicate ULID at index %d: %s", i, id)
		}
		seen[id] = true
		ids[i] = id
	}
	// Default entropy is monotonic, so consecutive IDs are strictly increasing
	// lexicographically.
	for i := 1; i < n; i++ {
		if ids[i] <= ids[i-1] {
			t.Fatalf("ULID not strictly increasing at %d: %q <= %q", i, ids[i], ids[i-1])
		}
	}
}

// --- Deduplication -----------------------------------------------------------

func TestDedupViolations_CollapsesDNFDuplicates(t *testing.T) {
	comp := ComponentRef{Name: "log4j-core", Version: "2.14.1"}
	vs := []Violation{
		{ID: "1", PolicyID: "POL-1", PolicyVersion: 1, Component: comp,
			Evidence: map[string]interface{}{"branch": "a"}},
		{ID: "2", PolicyID: "POL-1", PolicyVersion: 1, Component: comp,
			Evidence: map[string]interface{}{"branch": "b"}},
	}
	out := dedupViolations(vs)
	if len(out) != 1 {
		t.Fatalf("expected 1 violation after dedup, got %d", len(out))
	}
	if out[0].Evidence["branch"] != "a" {
		t.Errorf("dedup must preserve the first occurrence; evidence = %v", out[0].Evidence)
	}
}

func TestDedupViolations_KeepsDistinct(t *testing.T) {
	vs := []Violation{
		{PolicyID: "POL-1", PolicyVersion: 1, Component: ComponentRef{Name: "a", Version: "1"}},
		{PolicyID: "POL-1", PolicyVersion: 2, Component: ComponentRef{Name: "a", Version: "1"}}, // version differs
		{PolicyID: "POL-2", PolicyVersion: 1, Component: ComponentRef{Name: "a", Version: "1"}}, // policy differs
		{PolicyID: "POL-1", PolicyVersion: 1, Component: ComponentRef{Name: "b", Version: "1"}}, // component differs
	}
	if out := dedupViolations(vs); len(out) != 4 {
		t.Fatalf("expected 4 distinct violations, got %d", len(out))
	}
}

func TestDedupViolations_StableSortedOrder(t *testing.T) {
	mk := func(pid, name, version string) Violation {
		return Violation{PolicyID: pid, PolicyVersion: 1, Component: ComponentRef{Name: name, Version: version}}
	}
	vs := []Violation{
		mk("POL-2", "zzz", "1"),
		mk("POL-1", "bbb", "2"),
		mk("POL-1", "bbb", "1"),
		mk("POL-1", "aaa", "1"),
	}
	want := []Violation{
		mk("POL-1", "aaa", "1"),
		mk("POL-1", "bbb", "1"),
		mk("POL-1", "bbb", "2"),
		mk("POL-2", "zzz", "1"),
	}
	for run := 0; run < 3; run++ {
		got := dedupViolations(append([]Violation(nil), vs...))
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("run %d: order = %v, want %v", run, got, want)
		}
	}
}

// --- Evidence rewriting ------------------------------------------------------

func TestRewriteEvidenceForHumans_AgeToISO8601(t *testing.T) {
	comp := input.Component{Name: "x", Age: "P5Y", AgeSeconds: 157788000}
	raw := map[string]interface{}{
		"component.name": "x",
		"component.age":  int64(157788000), // seconds, as Rego extracts it
	}
	out := rewriteEvidenceForHumans(raw, comp, []string{"component.name", "component.age"})
	if out["component.age"] != "P5Y" {
		t.Errorf("component.age = %v, want ISO 8601 string P5Y", out["component.age"])
	}
	if out["component.name"] != "x" {
		t.Errorf("component.name = %v, want x (passed through unchanged)", out["component.name"])
	}
}

// --- InputHash ---------------------------------------------------------------

func sampleInput() input.EvaluationInput {
	return input.EvaluationInput{
		Project: input.Project{
			ID:       "proj-001",
			Name:     "svc",
			Licenses: []string{"Apache-2.0"},
		},
		Components: []input.Component{
			{Name: "log4j-core", Version: "2.14.1", Licenses: []string{"Apache-2.0"}},
		},
	}
}

func TestInputHash_StableForEqualInputs(t *testing.T) {
	h1 := inputHash(sampleInput())
	h2 := inputHash(sampleInput())
	if h1 != h2 {
		t.Errorf("inputHash not stable: %s != %s", h1, h2)
	}
	if !strings.HasPrefix(h1, "sha256:") {
		t.Errorf("inputHash missing sha256: prefix: %s", h1)
	}
}

func TestInputHash_DiffersOnAnyFieldChange(t *testing.T) {
	base := inputHash(sampleInput())

	in2 := sampleInput()
	in2.Project.Name = "changed"
	if inputHash(in2) == base {
		t.Error("inputHash should change when project.name changes")
	}

	in3 := sampleInput()
	in3.Components[0].Version = "9.9.9"
	if inputHash(in3) == base {
		t.Error("inputHash should change when a component field changes")
	}
}

// --- Serialization -----------------------------------------------------------

func TestViolation_JSON_OmitsEmptyOptionalFields(t *testing.T) {
	v := Violation{
		ID:            "01HZJWQH8N4F4M0P9Q3X2Z5K7T",
		PolicyID:      "POL-1",
		PolicyVersion: 1,
		Severity:      ir.SeverityWarn,
		Component:     ComponentRef{Name: "x", Version: "1"},
		Evidence:      map[string]interface{}{"component.name": "x"},
		EvaluatedAt:   time.Now().UTC(),
	}
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(data)
	for _, absent := range []string{"originalSeverity", "overrideId", "overrideAction", "inputHash", "purl"} {
		if strings.Contains(s, absent) {
			t.Errorf("expected %q to be omitted, got: %s", absent, s)
		}
	}
}

func TestViolation_JSON_IncludesOverrideFieldsWhenSet(t *testing.T) {
	orig := ir.SeverityFail
	v := Violation{
		ID:               "01HZJWQH8N4F4M0P9Q3X2Z5K7T",
		PolicyID:         "POL-1",
		PolicyVersion:    1,
		Severity:         ir.SeverityWarn,
		Component:        ComponentRef{Name: "x", Version: "1"},
		Evidence:         map[string]interface{}{},
		EvaluatedAt:      time.Now().UTC(),
		InputHash:        "sha256:abc",
		OriginalSeverity: &orig,
		OverrideID:       "01HY5K3Q000000000000000000",
		OverrideAction:   "change_severity",
	}
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(data)
	for _, present := range []string{"originalSeverity", "overrideId", "overrideAction", "inputHash"} {
		if !strings.Contains(s, present) {
			t.Errorf("expected %q to be present, got: %s", present, s)
		}
	}

	var back Violation
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.OriginalSeverity == nil || *back.OriginalSeverity != ir.SeverityFail {
		t.Errorf("OriginalSeverity round-trip failed: %v", back.OriginalSeverity)
	}
}

// --- Constructor (spec 05) ---------------------------------------------------

func TestNew_NoSideEffects(t *testing.T) {
	repo := &mockPolicyRepo{}
	res := &mockResolutionStore{}
	if _, err := New(repo, res, &mockOverrideRepo{}); err != nil {
		t.Fatalf("New: %v", err)
	}
	if l, g := repo.calls(); l != 0 || g != 0 {
		t.Errorf("New accessed the policy repo: listCalls=%d genCalls=%d", l, g)
	}
	if c := res.loadCalls(); c != 0 {
		t.Errorf("New accessed the resolution store: %d calls", c)
	}
}

func TestNew_RejectsNilDeps(t *testing.T) {
	if _, err := New(nil, &mockResolutionStore{}, &mockOverrideRepo{}); err == nil {
		t.Error("expected error for nil policy repo")
	}
	if _, err := New(&mockPolicyRepo{}, nil, &mockOverrideRepo{}); err == nil {
		t.Error("expected error for nil resolution store")
	}
	if _, err := New(&mockPolicyRepo{}, &mockResolutionStore{}, nil); err == nil {
		t.Error("expected error for nil override repo")
	}
}

// --- Reload (spec 05 / spec 10) ----------------------------------------------

func TestReload_PopulatesQueries(t *testing.T) {
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, licensePolicyPath)}}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, &mockOverrideRepo{})
	mustReload(t, ev)
	if got := ev.Stats().LoadedPolicies; got != 1 {
		t.Errorf("LoadedPolicies = %d, want 1", got)
	}
}

func TestReload_SkipsUncompilablePolicy(t *testing.T) {
	good := loadIRPolicy(t, licensePolicyPath)
	bad := loadIRPolicy(t, licensePolicyPath)
	bad.Metadata.ID = "POL-BAD-001"
	bad.Expression.Subject = "component.not_a_real_subject" // fails Validate
	repo := &mockPolicyRepo{policies: []ir.Policy{good, bad}}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, &mockOverrideRepo{})

	if err := ev.Reload(context.Background()); err != nil {
		t.Fatalf("Reload must not fail because of one bad policy: %v", err)
	}
	if got := ev.Stats().LoadedPolicies; got != 1 {
		t.Errorf("LoadedPolicies = %d, want 1 (bad policy skipped)", got)
	}
}

func TestReload_RetainsStateOnListError(t *testing.T) {
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, licensePolicyPath)}}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, &mockOverrideRepo{})
	mustReload(t, ev)
	before := ev.Stats().LoadedPolicies

	repo.setListErr(errors.New("db down"))
	if err := ev.Reload(context.Background()); err == nil {
		t.Fatal("expected Reload to fail when ListActive fails")
	}
	if after := ev.Stats().LoadedPolicies; after != before {
		t.Errorf("LoadedPolicies changed after failed reload: %d -> %d", before, after)
	}
}

func TestReload_RetainsStateOnResolutionError(t *testing.T) {
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, licensePolicyPath)}}
	res := &mockResolutionStore{data: testResolutions()}
	ev := newTestEvaluator(t, repo, res, &mockOverrideRepo{})
	mustReload(t, ev)
	before := ev.Stats().LoadedPolicies

	res.setLoadErr(errors.New("resolutions unavailable"))
	if err := ev.Reload(context.Background()); err == nil {
		t.Fatal("expected Reload to fail when resolutions.Load fails")
	}
	if after := ev.Stats().LoadedPolicies; after != before {
		t.Errorf("LoadedPolicies changed after failed reload: %d -> %d", before, after)
	}
}

// --- Evaluate (spec 05) ------------------------------------------------------

func TestEvaluate_EmptyWhenNoPolicies(t *testing.T) {
	ev := newTestEvaluator(t, &mockPolicyRepo{}, &mockResolutionStore{data: testResolutions()}, &mockOverrideRepo{})
	res, err := ev.Evaluate(context.Background(), triggeringInput())
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(res.Violations) != 0 {
		t.Errorf("expected 0 violations with no policies loaded, got %d", len(res.Violations))
	}
}

func TestEvaluate_ProducesViolation(t *testing.T) {
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, licensePolicyPath)}}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, &mockOverrideRepo{})
	mustReload(t, ev)

	res, err := ev.Evaluate(context.Background(), triggeringInput())
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(res.Violations) != 1 {
		t.Fatalf("expected 1 violation, got %d: %+v", len(res.Violations), res.Violations)
	}
	v := res.Violations[0]
	if v.PolicyID != "POL-LIC-001" {
		t.Errorf("PolicyID = %q, want POL-LIC-001", v.PolicyID)
	}
	if v.Severity != ir.SeverityFail {
		t.Errorf("Severity = %q, want FAIL", v.Severity)
	}
	if v.Component.Name != "log4j-core" {
		t.Errorf("Component.Name = %q, want log4j-core", v.Component.Name)
	}
	if v.ID == "" || v.InputHash == "" {
		t.Errorf("ID and InputHash must be set: id=%q hash=%q", v.ID, v.InputHash)
	}
	if res.Stats.ViolationsOut != 1 || res.Stats.ComponentsIn != 1 {
		t.Errorf("unexpected stats: %+v", res.Stats)
	}
}

func TestEvaluate_DeduplicatesDNFBranches(t *testing.T) {
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, crossedPolicyPath)}}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, &mockOverrideRepo{})
	mustReload(t, ev)

	// This component matches the license leaf AND both OR branches (crypto and
	// age), so both DNF branches fire; dedup must collapse them to one.
	in := input.EvaluationInput{
		Project: input.Project{ID: "proj-1", Licenses: []string{"GPL-2.0-only"}},
		Components: []input.Component{{
			Name: "bad-lib", Version: "1.0.0", Purl: "pkg:npm/bad-lib@1.0.0",
			Licenses:     []string{"Apache-2.0"},
			Age:          "P10Y",
			Cryptography: &input.Cryptography{Algorithms: []string{"MD5"}},
		}},
	}
	res, err := ev.Evaluate(context.Background(), in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(res.Violations) != 1 {
		t.Fatalf("expected 1 violation after dedup, got %d: %+v", len(res.Violations), res.Violations)
	}
}

func TestEvaluate_OverrideDisableDropsViolation(t *testing.T) {
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, licensePolicyPath)}}
	ovr := &mockOverrideRepo{overrides: []Override{{
		ID: "ovr-1", PolicyID: "POL-LIC-001", ProjectID: "proj-1",
		Action: ActionDisable, State: OverrideActive,
	}}}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, ovr)
	mustReload(t, ev)

	res, err := ev.Evaluate(context.Background(), triggeringInput())
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(res.Violations) != 0 {
		t.Errorf("disable override should drop the violation, got %d", len(res.Violations))
	}
}

func TestEvaluate_OverrideChangeSeverity(t *testing.T) {
	warn := ir.SeverityWarn
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, licensePolicyPath)}}
	ovr := &mockOverrideRepo{overrides: []Override{{
		ID: "ovr-1", PolicyID: "POL-LIC-001", ProjectID: "proj-1",
		Action: ActionChangeSeverity, NewSeverity: &warn, State: OverrideActive,
	}}}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, ovr)
	mustReload(t, ev)

	res, err := ev.Evaluate(context.Background(), triggeringInput())
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(res.Violations) != 1 {
		t.Fatalf("expected 1 violation, got %d", len(res.Violations))
	}
	v := res.Violations[0]
	if v.Severity != ir.SeverityWarn {
		t.Errorf("Severity = %q, want WARN (overridden)", v.Severity)
	}
	if v.OriginalSeverity == nil || *v.OriginalSeverity != ir.SeverityFail {
		t.Errorf("OriginalSeverity = %v, want FAIL", v.OriginalSeverity)
	}
	if v.OverrideID != "ovr-1" {
		t.Errorf("OverrideID = %q, want ovr-1", v.OverrideID)
	}
}

func TestEvaluate_FailsWhenOverrideLookupFails(t *testing.T) {
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, licensePolicyPath)}}
	ovr := &mockOverrideRepo{listErr: errors.New("override db down")}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, ovr)
	mustReload(t, ev)

	if _, err := ev.Evaluate(context.Background(), triggeringInput()); err == nil {
		t.Fatal("expected Evaluate to fail when the override lookup fails (no fallback)")
	}
}

func TestEvaluate_ConcurrentWithReload(t *testing.T) {
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, licensePolicyPath)}}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, &mockOverrideRepo{})
	mustReload(t, ev)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if _, err := ev.Evaluate(context.Background(), triggeringInput()); err != nil {
					t.Errorf("concurrent Evaluate: %v", err)
				}
			}
		}()
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := ev.Reload(context.Background()); err != nil {
				t.Errorf("concurrent Reload: %v", err)
			}
		}()
	}
	wg.Wait()
}

// --- Lifecycle (spec 10) -----------------------------------------------------

func TestStartStop_CleanShutdown(t *testing.T) {
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, licensePolicyPath)}}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, &mockOverrideRepo{},
		WithPollInterval(10*time.Millisecond), WithExpireInterval(10*time.Millisecond))
	mustReload(t, ev)

	ev.Start(context.Background())
	time.Sleep(50 * time.Millisecond)
	ev.Stop()
	ev.Stop() // must be idempotent
}

func TestPolling_TriggersReloadOnGenerationChange(t *testing.T) {
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, licensePolicyPath)}, generation: 1}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, &mockOverrideRepo{},
		WithPollInterval(10*time.Millisecond), WithExpireInterval(0))
	mustReload(t, ev) // lastGeneration = 1
	firstReload := ev.Stats().LastReload

	ev.Start(context.Background())
	defer ev.Stop()
	repo.setGeneration(2)

	deadline := time.After(2 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("polling did not trigger a reload within 2s of the generation change")
		default:
			if ev.Stats().LastReload.After(firstReload) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func TestPolling_NoReloadWhenGenerationUnchanged(t *testing.T) {
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, licensePolicyPath)}, generation: 5}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, &mockOverrideRepo{},
		WithPollInterval(10*time.Millisecond), WithExpireInterval(0))
	mustReload(t, ev)
	firstReload := ev.Stats().LastReload

	ev.Start(context.Background())
	defer ev.Stop()
	time.Sleep(120 * time.Millisecond) // several poll cycles, no generation change

	if ev.Stats().LastReload.After(firstReload) {
		t.Error("polling triggered a reload even though the generation did not change")
	}
}

// --- applyOverrides (spec 11) ------------------------------------------------

func TestApplyOverrides_ChangeSeverity(t *testing.T) {
	warn := ir.SeverityWarn
	vs := []Violation{{PolicyID: "P1", Severity: ir.SeverityFail}}
	ovr := []Override{{ID: "o1", PolicyID: "P1", Action: ActionChangeSeverity, NewSeverity: &warn, State: OverrideActive}}
	kept, disabled := applyOverrides(vs, ovr)
	if len(kept) != 1 || len(disabled) != 0 {
		t.Fatalf("kept=%d disabled=%d, want 1/0", len(kept), len(disabled))
	}
	if kept[0].Severity != ir.SeverityWarn {
		t.Errorf("severity not changed: %q", kept[0].Severity)
	}
	if kept[0].OriginalSeverity == nil || *kept[0].OriginalSeverity != ir.SeverityFail {
		t.Error("original severity not preserved")
	}
	if kept[0].OverrideID != "o1" || kept[0].OverrideAction != "change_severity" {
		t.Errorf("override provenance not set: id=%q action=%q", kept[0].OverrideID, kept[0].OverrideAction)
	}
}

func TestApplyOverrides_Disable(t *testing.T) {
	vs := []Violation{{PolicyID: "P1", Severity: ir.SeverityFail}}
	ovr := []Override{{ID: "o1", PolicyID: "P1", Action: ActionDisable, State: OverrideActive}}
	kept, disabled := applyOverrides(vs, ovr)
	if len(kept) != 0 {
		t.Errorf("disable should drop the violation from kept, got %d", len(kept))
	}
	if len(disabled) != 1 {
		t.Fatalf("disable should surface the violation in disabled, got %d", len(disabled))
	}
	if disabled[0].OverrideID != "o1" || disabled[0].OverrideAction != "disable" {
		t.Errorf("disabled violation missing override provenance: %+v", disabled[0])
	}
}

func TestApplyOverrides_NoMatchPassesThrough(t *testing.T) {
	vs := []Violation{{PolicyID: "P1", Severity: ir.SeverityFail}}
	ovr := []Override{{ID: "o1", PolicyID: "P-OTHER", Action: ActionDisable, State: OverrideActive}}
	kept, disabled := applyOverrides(vs, ovr)
	if len(kept) != 1 || len(disabled) != 0 {
		t.Fatalf("kept=%d disabled=%d, want 1/0", len(kept), len(disabled))
	}
	if kept[0].Severity != ir.SeverityFail || kept[0].OverrideID != "" {
		t.Errorf("non-matching override should leave the violation unchanged: %+v", kept[0])
	}
}

func TestApplyOverrides_IgnoresInactive(t *testing.T) {
	vs := []Violation{{PolicyID: "P1", Severity: ir.SeverityFail}}
	for _, st := range []OverrideState{OverrideExpired, OverrideRevoked} {
		ovr := []Override{{ID: "o1", PolicyID: "P1", Action: ActionDisable, State: st}}
		kept, disabled := applyOverrides(vs, ovr)
		if len(kept) != 1 || len(disabled) != 0 {
			t.Errorf("state %q: inactive override should be ignored, got kept=%d disabled=%d",
				st, len(kept), len(disabled))
		}
	}
}

func TestApplyOverrides_OnlyMatchingPolicies(t *testing.T) {
	warn := ir.SeverityWarn
	vs := []Violation{
		{PolicyID: "P1", Severity: ir.SeverityFail},
		{PolicyID: "P2", Severity: ir.SeverityFail},
	}
	ovr := []Override{{ID: "o1", PolicyID: "P1", Action: ActionChangeSeverity, NewSeverity: &warn, State: OverrideActive}}
	kept, _ := applyOverrides(vs, ovr)
	if len(kept) != 2 {
		t.Fatalf("expected 2 violations, got %d", len(kept))
	}
	var p1, p2 Violation
	for _, v := range kept {
		if v.PolicyID == "P1" {
			p1 = v
		} else {
			p2 = v
		}
	}
	if p1.Severity != ir.SeverityWarn {
		t.Errorf("P1 should be overridden to WARN, got %q", p1.Severity)
	}
	if p2.Severity != ir.SeverityFail || p2.OverrideID != "" {
		t.Errorf("P2 should be untouched, got %+v", p2)
	}
}

func TestApplyOverrides_AllComponentsOfSamePolicy(t *testing.T) {
	vs := []Violation{
		{PolicyID: "P1", Component: ComponentRef{Name: "a"}, Severity: ir.SeverityFail},
		{PolicyID: "P1", Component: ComponentRef{Name: "b"}, Severity: ir.SeverityFail},
	}
	ovr := []Override{{ID: "o1", PolicyID: "P1", Action: ActionDisable, State: OverrideActive}}
	kept, disabled := applyOverrides(vs, ovr)
	if len(kept) != 0 || len(disabled) != 2 {
		t.Errorf("disable should move every violation of the policy to disabled, got kept=%d disabled=%d",
			len(kept), len(disabled))
	}
}

// --- disabled-by-override surfaced through Evaluate (spec 11) ----------------

func TestEvaluate_DisabledByOverride_Surfaced(t *testing.T) {
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, licensePolicyPath)}}
	ovr := &mockOverrideRepo{overrides: []Override{{
		ID: "ovr-1", PolicyID: "POL-LIC-001", ProjectID: "proj-1",
		Action: ActionDisable, State: OverrideActive,
	}}}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, ovr)
	mustReload(t, ev)

	res, err := ev.Evaluate(context.Background(), triggeringInput())
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(res.Violations) != 0 {
		t.Errorf("disable override should leave Violations empty, got %d", len(res.Violations))
	}
	if len(res.DisabledByOverride) != 1 {
		t.Fatalf("disable override should surface 1 in DisabledByOverride, got %d", len(res.DisabledByOverride))
	}
	if res.DisabledByOverride[0].OverrideID != "ovr-1" {
		t.Errorf("disabled violation missing override id: %+v", res.DisabledByOverride[0])
	}
	if res.InputHash == "" {
		t.Error("EvaluationResult.InputHash should be populated")
	}
}

// --- evaluator audit emission (spec 12) --------------------------------------

func TestReload_EmitsAuditEvents(t *testing.T) {
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, licensePolicyPath)}}
	sink := &recordingAuditSink{}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, &mockOverrideRepo{},
		WithAuditSink(sink))
	mustReload(t, ev)

	types := sink.eventTypes()
	if !containsStr(types, audit.EventEvaluatorReloadStarted) ||
		!containsStr(types, audit.EventEvaluatorReloadCompleted) {
		t.Errorf("reload should emit reload_started + reload_completed, got %v", types)
	}
}

func TestReload_AuditsCompileFailed(t *testing.T) {
	bad := loadIRPolicy(t, licensePolicyPath)
	bad.Metadata.ID = "POL-BAD"
	bad.Expression.Subject = "component.not_a_real_subject" // fails Validate
	repo := &mockPolicyRepo{policies: []ir.Policy{bad}}
	sink := &recordingAuditSink{}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, &mockOverrideRepo{},
		WithAuditSink(sink))
	mustReload(t, ev)

	if !containsStr(sink.eventTypes(), audit.EventPolicyCompileFailed) {
		t.Errorf("a policy that fails to compile should emit policy.compile_failed, got %v", sink.eventTypes())
	}
}

// --- Loop disabling (spec 10) ------------------------------------------------

func TestStart_PollIntervalZeroDisablesPolling(t *testing.T) {
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, licensePolicyPath)}, generation: 1}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, &mockOverrideRepo{},
		WithPollInterval(0), WithExpireInterval(0))
	mustReload(t, ev)
	firstReload := ev.Stats().LastReload

	ev.Start(context.Background())
	defer ev.Stop()
	repo.setGeneration(99) // would trigger a reload if polling were enabled
	time.Sleep(80 * time.Millisecond)

	if ev.Stats().LastReload.After(firstReload) {
		t.Error("pollInterval=0 should disable polling, but a reload was triggered")
	}
}

func TestStart_ExpireIntervalZeroDisablesExpiration(t *testing.T) {
	repo := &mockPolicyRepo{policies: []ir.Policy{loadIRPolicy(t, licensePolicyPath)}}
	ovr := &mockOverrideRepo{}
	ev := newTestEvaluator(t, repo, &mockResolutionStore{data: testResolutions()}, ovr,
		WithPollInterval(0), WithExpireInterval(0))
	mustReload(t, ev)

	ev.Start(context.Background())
	defer ev.Stop()
	time.Sleep(80 * time.Millisecond)

	if n := atomic.LoadInt32(&ovr.expireCalls); n != 0 {
		t.Errorf("expireInterval=0 should disable the expiration loop, but ExpireDue ran %d times", n)
	}
}
