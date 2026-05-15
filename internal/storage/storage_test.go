package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/scanoss/policy-engine/internal/audit"
	"github.com/scanoss/policy-engine/internal/evaluator"
	"github.com/scanoss/policy-engine/internal/ir"
)

// --- helpers -----------------------------------------------------------------

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Join(filepath.Dir(file), "..", "..")
}

func newTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := RunMigrations(context.Background(), db, filepath.Join(repoRoot(t), "migrations")); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	return db
}

// policyIR loads the canonical license-policy fixture and rewrites its id (and
// optionally its description, to produce a distinct IR hash).
func policyIR(t *testing.T, id, description string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "testdata", "policy_license.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var p ir.Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	p.Metadata.ID = id
	if description != "" {
		p.Metadata.Description = description
	}
	out, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return out
}

func newRepos(t *testing.T) (*sql.DB, PolicyRepository, ViolationRepository, OverrideRepository, AuditLogger) {
	t.Helper()
	db := newTestDB(t)
	al := NewAuditLogger(db)
	return db, NewPolicyRepository(db, al), NewViolationRepository(db, al), NewOverrideRepository(db, al), al
}

func countRows(t *testing.T, db *sql.DB, query string, args ...interface{}) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("count query %q: %v", query, err)
	}
	return n
}

// --- migrations --------------------------------------------------------------

func TestMigrations_ApplyCleanly(t *testing.T) {
	db := newTestDB(t)
	for _, table := range []string{"policy_versions", "violations", "overrides", "audit_log", "system_state"} {
		if _, err := db.Exec("SELECT 1 FROM " + table + " WHERE 1=0"); err != nil {
			t.Errorf("table %q not usable after migration: %v", table, err)
		}
	}
	if got := countRows(t, db, `SELECT value FROM system_state WHERE key = 'policy_generation'`); got != 0 {
		t.Errorf("seed policy_generation = %d, want 0", got)
	}
}

// --- PolicyRepository --------------------------------------------------------

func TestPolicyRepo_SaveCreatesVersion1(t *testing.T) {
	_, policies, _, _, _ := newRepos(t)
	ctx := context.Background()

	p, err := policies.Save(ctx, policyIR(t, "POL-A", ""), "alice", "initial")
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if p.Version != 1 || p.Status != "active" {
		t.Errorf("got version=%d status=%q, want 1/active", p.Version, p.Status)
	}
}

func TestPolicyRepo_SaveIncrementsAndArchives(t *testing.T) {
	db, policies, _, _, _ := newRepos(t)
	ctx := context.Background()

	if _, err := policies.Save(ctx, policyIR(t, "POL-A", "v1"), "alice", ""); err != nil {
		t.Fatalf("Save v1: %v", err)
	}
	p2, err := policies.Save(ctx, policyIR(t, "POL-A", "v2"), "alice", "")
	if err != nil {
		t.Fatalf("Save v2: %v", err)
	}
	if p2.Version != 2 {
		t.Errorf("second Save version = %d, want 2", p2.Version)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM policy_versions WHERE policy_id='POL-A' AND status='active'`); n != 1 {
		t.Errorf("active versions = %d, want exactly 1", n)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM policy_versions WHERE policy_id='POL-A' AND status='archived'`); n != 1 {
		t.Errorf("archived versions = %d, want 1", n)
	}
}

func TestPolicyRepo_SaveIdempotentOnSameHash(t *testing.T) {
	db, policies, _, _, _ := newRepos(t)
	ctx := context.Background()
	ir1 := policyIR(t, "POL-A", "same")

	first, err := policies.Save(ctx, ir1, "alice", "")
	if err != nil {
		t.Fatalf("Save 1: %v", err)
	}
	second, err := policies.Save(ctx, ir1, "alice", "")
	if err != nil {
		t.Fatalf("Save 2: %v", err)
	}
	if second.Version != first.Version {
		t.Errorf("idempotent Save created a new version: %d -> %d", first.Version, second.Version)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM policy_versions WHERE policy_id='POL-A'`); n != 1 {
		t.Errorf("rows for POL-A = %d, want 1 (idempotent)", n)
	}
}

func TestPolicyRepo_SaveIncrementsGeneration(t *testing.T) {
	db, policies, _, _, _ := newRepos(t)
	ctx := context.Background()

	before := countRows(t, db, `SELECT value FROM system_state WHERE key='policy_generation'`)
	if _, err := policies.Save(ctx, policyIR(t, "POL-A", ""), "alice", ""); err != nil {
		t.Fatalf("Save: %v", err)
	}
	after := countRows(t, db, `SELECT value FROM system_state WHERE key='policy_generation'`)
	if after != before+1 {
		t.Errorf("policy_generation %d -> %d, want +1", before, after)
	}
}

func TestPolicyRepo_ConcurrentSaveSamePolicy(t *testing.T) {
	_, policies, _, _, _ := newRepos(t)
	ctx := context.Background()
	const n = 8

	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// Distinct IR per goroutine so each is a real new version.
			if _, err := policies.Save(ctx, policyIR(t, "POL-A", string(rune('a'+i))), "alice", ""); err != nil {
				t.Errorf("concurrent Save: %v", err)
			}
		}(i)
	}
	wg.Wait()

	versions, err := policies.ListVersions(ctx, "POL-A")
	if err != nil {
		t.Fatalf("ListVersions: %v", err)
	}
	if len(versions) != n {
		t.Errorf("got %d versions, want %d", len(versions), n)
	}
	active := 0
	for _, v := range versions {
		if v.Status == "active" {
			active++
		}
	}
	if active != 1 {
		t.Errorf("active versions = %d, want exactly 1", active)
	}
}

func TestPolicyRepo_ArchiveAndGet(t *testing.T) {
	_, policies, _, _, _ := newRepos(t)
	ctx := context.Background()

	if _, err := policies.Save(ctx, policyIR(t, "POL-A", ""), "alice", ""); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := policies.Archive(ctx, "POL-A", "alice", "deprecated"); err != nil {
		t.Fatalf("Archive: %v", err)
	}
	if _, err := policies.GetActive(ctx, "POL-A"); err != ErrNotFound {
		t.Errorf("GetActive after archive = %v, want ErrNotFound", err)
	}
	if err := policies.Archive(ctx, "POL-A", "alice", "again"); err != ErrNotFound {
		t.Errorf("Archive with no active version = %v, want ErrNotFound", err)
	}
}

// --- ViolationRepository -----------------------------------------------------

func sampleViolations(policyID string, version int, n int) []evaluator.Violation {
	vs := make([]evaluator.Violation, n)
	base := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	for i := 0; i < n; i++ {
		vs[i] = evaluator.Violation{
			ID:            ulidLike(i),
			PolicyID:      policyID,
			PolicyVersion: version,
			Severity:      ir.SeverityFail,
			Component:     evaluator.ComponentRef{Name: "comp", Version: "1.0.0"},
			Evidence:      map[string]interface{}{"component.name": "comp"},
			EvaluatedAt:   base.Add(time.Duration(i) * time.Second),
			InputHash:     "sha256:abc",
		}
	}
	return vs
}

// ulidLike returns a 26-char lexically-ordered id for tests (CHAR(26) column).
func ulidLike(i int) string {
	return "01HZTEST0000000000000000" + string(rune('A'+i/26)) + string(rune('A'+i%26))
}

func TestViolationRepo_SaveBatchAtomic(t *testing.T) {
	_, policies, violations, _, _ := newRepos(t)
	ctx := context.Background()

	p, err := policies.Save(ctx, policyIR(t, "POL-A", ""), "alice", "")
	if err != nil {
		t.Fatalf("Save policy: %v", err)
	}
	batch := sampleViolations(p.ID, p.Version, 5)
	if err := violations.SaveBatch(ctx, batch, "proj-1"); err != nil {
		t.Fatalf("SaveBatch: %v", err)
	}
	for _, v := range batch {
		got, err := violations.Get(ctx, v.ID)
		if err != nil {
			t.Fatalf("Get %s: %v", v.ID, err)
		}
		if got.State != "open" || got.ProjectID != "proj-1" {
			t.Errorf("violation %s: state=%q project=%q", v.ID, got.State, got.ProjectID)
		}
	}
}

func TestViolationRepo_SaveBatchForeignKey(t *testing.T) {
	_, _, violations, _, _ := newRepos(t)
	ctx := context.Background()
	// No policy version exists -> FK violation.
	err := violations.SaveBatch(ctx, sampleViolations("POL-MISSING", 1, 1), "proj-1")
	if err == nil {
		t.Fatal("expected FK violation inserting a violation for a missing policy version")
	}
}

func TestViolationRepo_ListPaginates(t *testing.T) {
	_, policies, violations, _, _ := newRepos(t)
	ctx := context.Background()

	p, err := policies.Save(ctx, policyIR(t, "POL-A", ""), "alice", "")
	if err != nil {
		t.Fatalf("Save policy: %v", err)
	}
	if err := violations.SaveBatch(ctx, sampleViolations(p.ID, p.Version, 10), "proj-1"); err != nil {
		t.Fatalf("SaveBatch: %v", err)
	}

	seen := map[string]bool{}
	cursor := ""
	pages := 0
	for {
		page, next, total, err := violations.List(ctx, ViolationFilter{Limit: 4, Cursor: cursor})
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if total != 10 {
			t.Errorf("total = %d, want 10", total)
		}
		for _, v := range page {
			if seen[v.ID] {
				t.Errorf("duplicate id across pages: %s", v.ID)
			}
			seen[v.ID] = true
		}
		pages++
		if next == "" {
			break
		}
		cursor = next
		if pages > 5 {
			t.Fatal("pagination did not terminate")
		}
	}
	if len(seen) != 10 {
		t.Errorf("paginated %d distinct violations, want 10", len(seen))
	}
}

func TestViolationRepo_SetStateAndAudit(t *testing.T) {
	db, policies, violations, _, _ := newRepos(t)
	ctx := context.Background()

	p, err := policies.Save(ctx, policyIR(t, "POL-A", ""), "alice", "")
	if err != nil {
		t.Fatalf("Save policy: %v", err)
	}
	batch := sampleViolations(p.ID, p.Version, 1)
	if err := violations.SaveBatch(ctx, batch, "proj-1"); err != nil {
		t.Fatalf("SaveBatch: %v", err)
	}
	id := batch[0].ID

	if err := violations.SetState(ctx, id, "suppressed", "bob", "accepted risk"); err != nil {
		t.Fatalf("SetState suppressed: %v", err)
	}
	got, _ := violations.Get(ctx, id)
	if got.State != "suppressed" {
		t.Errorf("state = %q, want suppressed", got.State)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM audit_log WHERE event_type='violation.suppressed' AND entity_id=?`, id); n != 1 {
		t.Errorf("audit rows for suppress = %d, want 1", n)
	}

	if err := violations.SetState(ctx, id, "resolved", "bob", "fixed"); err != nil {
		t.Fatalf("SetState resolved: %v", err)
	}
	// Cannot transition out of a terminal state.
	if err := violations.SetState(ctx, id, "suppressed", "bob", "x"); !errors.Is(err, ErrInvalidStateTransition) {
		t.Errorf("re-suppress resolved = %v, want ErrInvalidStateTransition", err)
	}
	if err := violations.SetState(ctx, "nope", "suppressed", "bob", "x"); err != ErrNotFound {
		t.Errorf("SetState missing violation = %v, want ErrNotFound", err)
	}
}

// --- OverrideRepository ------------------------------------------------------

func warnSeverity() *string { s := "WARN"; return &s }

func TestOverrideRepo_CreateRejectsDuplicate(t *testing.T) {
	_, _, _, overrides, _ := newRepos(t)
	ctx := context.Background()

	o := Override{
		PolicyID: "POL-A", ProjectID: "proj-1", Action: "change_severity",
		NewSeverity: warnSeverity(), Justification: "internal tool", CreatedBy: "alice",
		CreatedAgainstVersion: 1,
	}
	if _, err := overrides.Create(ctx, o); err != nil {
		t.Fatalf("Create 1: %v", err)
	}
	if _, err := overrides.Create(ctx, o); err != ErrOverrideExists {
		t.Errorf("duplicate Create = %v, want ErrOverrideExists", err)
	}
}

func TestOverrideRepo_ExpireDue(t *testing.T) {
	db, _, _, overrides, _ := newRepos(t)
	ctx := context.Background()

	past := time.Now().UTC().Add(-time.Hour)
	future := time.Now().UTC().Add(time.Hour)

	due := Override{
		PolicyID: "POL-A", ProjectID: "proj-1", Action: "disable",
		Justification: "x", CreatedBy: "alice", CreatedAgainstVersion: 1, ExpiresAt: &past,
	}
	notDue := Override{
		PolicyID: "POL-B", ProjectID: "proj-1", Action: "disable",
		Justification: "x", CreatedBy: "alice", CreatedAgainstVersion: 1, ExpiresAt: &future,
	}
	permanent := Override{
		PolicyID: "POL-C", ProjectID: "proj-1", Action: "disable",
		Justification: "x", CreatedBy: "alice", CreatedAgainstVersion: 1,
	}
	for _, o := range []Override{due, notDue, permanent} {
		if _, err := overrides.Create(ctx, o); err != nil {
			t.Fatalf("Create: %v", err)
		}
	}

	n, err := overrides.ExpireDue(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("ExpireDue: %v", err)
	}
	if n != 1 {
		t.Errorf("ExpireDue expired %d, want 1", n)
	}
	if got := countRows(t, db, `SELECT COUNT(*) FROM overrides WHERE state='active'`); got != 2 {
		t.Errorf("active overrides after expire = %d, want 2", got)
	}
	if got := countRows(t, db, `SELECT COUNT(*) FROM audit_log WHERE event_type='override.expired'`); got != 1 {
		t.Errorf("override.expired audit rows = %d, want 1", got)
	}
}

func TestOverrideRepo_RevokeAndList(t *testing.T) {
	_, _, _, overrides, _ := newRepos(t)
	ctx := context.Background()

	created, err := overrides.Create(ctx, Override{
		PolicyID: "POL-A", ProjectID: "proj-1", Action: "disable",
		Justification: "x", CreatedBy: "alice", CreatedAgainstVersion: 1,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if list, _ := overrides.ListActiveForProject(ctx, "proj-1"); len(list) != 1 {
		t.Errorf("ListActiveForProject = %d, want 1", len(list))
	}
	if err := overrides.Revoke(ctx, created.ID, "bob", "no longer needed"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if list, _ := overrides.ListActiveForProject(ctx, "proj-1"); len(list) != 0 {
		t.Errorf("ListActiveForProject after revoke = %d, want 0", len(list))
	}
	if err := overrides.Revoke(ctx, created.ID, "bob", "again"); !errors.Is(err, ErrInvalidStateTransition) {
		t.Errorf("re-revoke = %v, want ErrInvalidStateTransition", err)
	}
}

// --- AuditLogger -------------------------------------------------------------

func TestAuditLogger_LogAndLogTx(t *testing.T) {
	db := newTestDB(t)
	al := NewAuditLogger(db)
	ctx := context.Background()

	if err := al.Log(ctx, AuditEvent{
		EventType: "policy.created", EntityType: "policy", EntityID: "POL-A",
		Detail: map[string]interface{}{"version": 1}, Actor: "alice",
	}); err != nil {
		t.Fatalf("Log: %v", err)
	}

	err := withTx(ctx, db, func(tx *sql.Tx) error {
		return al.LogTx(ctx, tx, AuditEvent{
			EventType: "policy.archived", EntityType: "policy", EntityID: "POL-A", Actor: "bob",
		})
	})
	if err != nil {
		t.Fatalf("LogTx: %v", err)
	}

	if n := countRows(t, db, `SELECT COUNT(*) FROM audit_log`); n != 2 {
		t.Errorf("audit rows = %d, want 2", n)
	}
	// Detail JSON is valid and occurred_at was defaulted.
	var detail sql.NullString
	var occurredAt string
	if err := db.QueryRow(`SELECT detail_json, occurred_at FROM audit_log WHERE event_type='policy.created'`).
		Scan(&detail, &occurredAt); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if !detail.Valid || !json.Valid([]byte(detail.String)) {
		t.Errorf("detail_json invalid: %q", detail.String)
	}
	if _, err := parseTS(occurredAt); err != nil {
		t.Errorf("occurred_at not a valid timestamp: %v", err)
	}
}

// --- Audit catalog & schemas (spec 12) --------------------------------------

func TestAuditLogger_RejectsUnknownEventType(t *testing.T) {
	db := newTestDB(t)
	al := NewAuditLogger(db)
	ctx := context.Background()

	if err := al.Log(ctx, AuditEvent{
		EventType: "policy.deleted", EntityType: "policy", EntityID: "X", Actor: "a",
	}); err == nil {
		t.Error("Log should reject an unknown event_type")
	}

	err := withTx(ctx, db, func(tx *sql.Tx) error {
		return al.LogTx(ctx, tx, AuditEvent{
			EventType: "made.up", EntityType: "policy", EntityID: "X", Actor: "a",
		})
	})
	if err == nil {
		t.Error("LogTx should reject an unknown event_type")
	}
}

func TestAuditLogger_AllEventTypesWritable(t *testing.T) {
	db := newTestDB(t)
	al := NewAuditLogger(db)
	reader := NewAuditReader(db)
	ctx := context.Background()

	events := []string{
		audit.EventPolicyCreated, audit.EventPolicyUpdated, audit.EventPolicyArchived,
		audit.EventPolicyCompileFailed, audit.EventPolicyUpdatedWithActiveOverrides,
		audit.EventOverrideCreated, audit.EventOverrideRevoked, audit.EventOverrideExpired,
		audit.EventViolationSuppressed, audit.EventViolationResolved,
		audit.EventEvaluatorReloadStarted, audit.EventEvaluatorReloadCompleted,
		audit.EventEvaluatorReloadFailed, audit.EventEvaluationPersisted, audit.EventEvaluationExecuted,
	}
	for _, et := range events {
		if err := al.Log(ctx, AuditEvent{
			EventType: et, EntityType: "x", EntityID: "id", Actor: "a",
		}); err != nil {
			t.Fatalf("write %q: %v", et, err)
		}
	}
	got, _, err := reader.ListAuditEvents(ctx, AuditFilter{Limit: 100})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != len(events) {
		t.Errorf("wrote %d event types, read back %d", len(events), len(got))
	}
}

func TestAuditLogger_DetailRoundTrip(t *testing.T) {
	db := newTestDB(t)
	al := NewAuditLogger(db)
	reader := NewAuditReader(db)
	ctx := context.Background()

	detail := audit.PolicyUpdatedDetail{
		FromVersion: 1, ToVersion: 2, IRHash: "hash2", PreviousIRHash: "hash1", ChangeNote: "note",
	}
	if err := al.Log(ctx, AuditEvent{
		EventType: audit.EventPolicyUpdated, EntityType: audit.EntityPolicy, EntityID: "POL-A",
		Detail: detail, Actor: "alice",
	}); err != nil {
		t.Fatalf("Log: %v", err)
	}
	events, _, err := reader.ListAuditEvents(ctx, AuditFilter{EventType: audit.EventPolicyUpdated, Limit: 10})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	var back audit.PolicyUpdatedDetail
	if err := json.Unmarshal(events[0].DetailJSON, &back); err != nil {
		t.Fatalf("unmarshal detail: %v", err)
	}
	if back != detail {
		t.Errorf("detail round-trip mismatch:\n got  %+v\n want %+v", back, detail)
	}
}

func TestAuditLogger_RollbackDiscardsRow(t *testing.T) {
	db := newTestDB(t)
	al := NewAuditLogger(db)
	ctx := context.Background()

	_ = withTx(ctx, db, func(tx *sql.Tx) error {
		if err := al.LogTx(ctx, tx, AuditEvent{
			EventType: audit.EventPolicyCreated, EntityType: "policy", EntityID: "X", Actor: "a",
		}); err != nil {
			return err
		}
		return errors.New("force rollback")
	})
	if n := countRows(t, db, `SELECT COUNT(*) FROM audit_log`); n != 0 {
		t.Errorf("rollback should discard the audit row, found %d", n)
	}
}

func TestAuditReader_FilterByEventType(t *testing.T) {
	db := newTestDB(t)
	al := NewAuditLogger(db)
	reader := NewAuditReader(db)
	ctx := context.Background()

	for _, et := range []string{
		audit.EventPolicyCreated, audit.EventPolicyArchived, audit.EventPolicyCreated,
	} {
		if err := al.Log(ctx, AuditEvent{
			EventType: et, EntityType: "policy", EntityID: "POL-A", Actor: "a",
		}); err != nil {
			t.Fatalf("Log: %v", err)
		}
	}
	got, _, err := reader.ListAuditEvents(ctx, AuditFilter{EventType: audit.EventPolicyCreated, Limit: 10})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("filter by event_type returned %d, want 2", len(got))
	}
	for _, e := range got {
		if e.EventType != audit.EventPolicyCreated {
			t.Errorf("filter leaked event type %q", e.EventType)
		}
	}
}

// TestRepos_EmitSpecifiedAuditEvents checks that the state-changing repository
// operations write the audit events spec/12-audit-log.md says they should,
// with detail payloads that parse against the typed schemas.
func TestRepos_EmitSpecifiedAuditEvents(t *testing.T) {
	db, policies, _, overrides, _ := newRepos(t)
	reader := NewAuditReader(db)
	ctx := context.Background()

	if _, err := policies.Save(ctx, policyIR(t, "POL-A", "v1"), "alice", "first"); err != nil {
		t.Fatalf("Save v1: %v", err)
	}
	if _, err := policies.Save(ctx, policyIR(t, "POL-A", "v2"), "alice", "second"); err != nil {
		t.Fatalf("Save v2: %v", err)
	}
	if err := policies.Archive(ctx, "POL-A", "alice", "deprecated"); err != nil {
		t.Fatalf("Archive: %v", err)
	}
	created, err := overrides.Create(ctx, Override{
		PolicyID: "POL-A", ProjectID: "proj-1", Action: "disable",
		Justification: "x", CreatedBy: "alice", CreatedAgainstVersion: 2,
	})
	if err != nil {
		t.Fatalf("override Create: %v", err)
	}
	if err := overrides.Revoke(ctx, created.ID, "bob", "no longer needed"); err != nil {
		t.Fatalf("override Revoke: %v", err)
	}

	all, _, err := reader.ListAuditEvents(ctx, AuditFilter{Limit: 100})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	byType := map[string]AuditRecord{}
	for _, e := range all {
		byType[e.EventType] = e
	}
	for _, want := range []string{
		audit.EventPolicyCreated, audit.EventPolicyUpdated, audit.EventPolicyArchived,
		audit.EventOverrideCreated, audit.EventOverrideRevoked,
	} {
		if _, ok := byType[want]; !ok {
			t.Errorf("expected an audit event of type %q", want)
		}
	}

	// policy.created detail carries version + irHash.
	var pc audit.PolicyCreatedDetail
	if err := json.Unmarshal(byType[audit.EventPolicyCreated].DetailJSON, &pc); err != nil {
		t.Fatalf("parse policy.created detail: %v", err)
	}
	if pc.Version != 1 || pc.IRHash == "" {
		t.Errorf("policy.created detail = %+v, want version 1 and a non-empty irHash", pc)
	}
	// policy.updated detail carries from/to versions.
	var pu audit.PolicyUpdatedDetail
	if err := json.Unmarshal(byType[audit.EventPolicyUpdated].DetailJSON, &pu); err != nil {
		t.Fatalf("parse policy.updated detail: %v", err)
	}
	if pu.FromVersion != 1 || pu.ToVersion != 2 {
		t.Errorf("policy.updated detail = %+v, want from 1 to 2", pu)
	}
}
