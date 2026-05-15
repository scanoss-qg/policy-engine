package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/scanoss/policy-engine/internal/evaluator"
	"github.com/scanoss/policy-engine/internal/ir"
	"github.com/scanoss/policy-engine/internal/resolutions"
	"github.com/scanoss/policy-engine/internal/storage"
)

func TestMain(m *testing.M) {
	gin.SetMode(gin.TestMode)
	os.Exit(m.Run())
}

// --- harness -----------------------------------------------------------------

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Join(filepath.Dir(file), "..", "..")
}

// loadPolicyJSON loads the canonical license-policy fixture and rewrites its id.
func loadPolicyJSON(t *testing.T, id string) []byte {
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
	out, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return out
}

// triggeringInputBody returns an /evaluate request body whose component breaches
// the license policy (Apache-2.0 component under a GPL-2.0-only project).
func triggeringInputBody(t *testing.T) []byte {
	t.Helper()
	body := map[string]interface{}{
		"input": map[string]interface{}{
			"project": map[string]interface{}{
				"id": "proj-1", "name": "svc", "licenses": []string{"GPL-2.0-only"},
			},
			"components": []map[string]interface{}{{
				"name": "log4j-core", "version": "2.14.1",
				"purl": "pkg:maven/log4j@2.14.1", "licenses": []string{"Apache-2.0"},
			}},
		},
	}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal input: %v", err)
	}
	return b
}

// newTestServer wires the full stack (real DB, repos, evaluator) behind an
// httptest server. When reload is true the evaluator performs its initial
// reload before the server starts.
func newTestServer(t *testing.T, reload bool) (*httptest.Server, *sql.DB) {
	t.Helper()
	ctx := context.Background()

	db, err := storage.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.RunMigrations(ctx, db, filepath.Join(repoRoot(t), "migrations")); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	al := storage.NewAuditLogger(db)
	policies := storage.NewPolicyRepository(db, al)
	violations := storage.NewViolationRepository(db, al)
	overrides := storage.NewOverrideRepository(db, al)
	sysState := storage.NewSystemStateRepository(db)
	auditReader := storage.NewAuditReader(db)
	resStore := resolutions.NewEmbeddedStore([]string{"osadl-matrix", "nist-insecure-algorithms"})

	ev, err := evaluator.New(
		storage.NewEvaluatorPolicyRepo(policies, sysState),
		resStore,
		storage.NewEvaluatorOverrideRepo(overrides),
		evaluator.WithLogger(discardLogger()),
		evaluator.WithPollInterval(0),
		evaluator.WithExpireInterval(0),
	)
	if err != nil {
		t.Fatalf("evaluator.New: %v", err)
	}
	if reload {
		if err := ev.Reload(ctx); err != nil {
			t.Fatalf("initial reload: %v", err)
		}
	}

	router := NewRouter(Deps{
		Evaluator:  ev,
		Policies:   policies,
		Violations: violations,
		Overrides:  overrides,
		Audit:      auditReader,
		AuditLog:   al,
		DB:         db,
		Logger:     discardLogger(),
		Version:    "test",
	})
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)
	return srv, db
}

func do(t *testing.T, method, url string, body []byte, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	return resp, respBody
}

func errorCode(t *testing.T, body []byte) string {
	t.Helper()
	var eb errorBody
	if err := json.Unmarshal(body, &eb); err != nil {
		t.Fatalf("unmarshal error body %q: %v", body, err)
	}
	return eb.Error.Code
}

// --- system ------------------------------------------------------------------

func TestHealth_NoAuth(t *testing.T) {
	srv, _ := newTestServer(t, true)
	resp, body := do(t, "GET", srv.URL+"/api/v1/health", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, body)
	}
}

func TestReady_503BeforeReload(t *testing.T) {
	srv, _ := newTestServer(t, false) // no initial reload
	resp, _ := do(t, "GET", srv.URL+"/api/v1/ready", nil, nil)
	if resp.StatusCode != 503 {
		t.Errorf("ready before reload = %d, want 503", resp.StatusCode)
	}

	srv2, _ := newTestServer(t, true)
	resp2, _ := do(t, "GET", srv2.URL+"/api/v1/ready", nil, nil)
	if resp2.StatusCode != 200 {
		t.Errorf("ready after reload = %d, want 200", resp2.StatusCode)
	}
}

func TestReload(t *testing.T) {
	srv, _ := newTestServer(t, true)
	resp, body := do(t, "POST", srv.URL+"/api/v1/reload", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("reload status = %d, want 200; body=%s", resp.StatusCode, body)
	}
}

// --- catalogs ----------------------------------------------------------------

func TestCatalogs(t *testing.T) {
	srv, _ := newTestServer(t, true)
	resp, body := do(t, "GET", srv.URL+"/api/v1/catalogs", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var got struct {
		Subjects    []subjectEntry    `json:"subjects"`
		Operators   []operatorEntry   `json:"operators"`
		Resolutions []resolutionEntry `json:"resolutions"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(got.Subjects) == 0 || len(got.Operators) == 0 || len(got.Resolutions) == 0 {
		t.Errorf("catalogs incomplete: %d subjects, %d operators, %d resolutions",
			len(got.Subjects), len(got.Operators), len(got.Resolutions))
	}
}

// --- policies ----------------------------------------------------------------

func TestCreatePolicy_201(t *testing.T) {
	srv, _ := newTestServer(t, true)
	resp, body := do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, "POL-A"), nil)
	if resp.StatusCode != 201 {
		t.Fatalf("status = %d, want 201; body=%s", resp.StatusCode, body)
	}
	var got struct {
		Policy policyResponse `json:"policy"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Policy.ID != "POL-A" || got.Policy.Version != 1 || got.Policy.Status != "active" {
		t.Errorf("unexpected policy: %+v", got.Policy)
	}
}

func TestCreatePolicy_ValidationFailed_400(t *testing.T) {
	srv, _ := newTestServer(t, true)
	resp, body := do(t, "POST", srv.URL+"/api/v1/policies", []byte(`{"apiVersion":"wrong"}`), nil)
	if resp.StatusCode != 400 {
		t.Fatalf("status = %d, want 400; body=%s", resp.StatusCode, body)
	}
	if code := errorCode(t, body); code != codeValidationFailed {
		t.Errorf("error code = %q, want %q", code, codeValidationFailed)
	}
}

func TestCreatePolicy_Conflict_409(t *testing.T) {
	srv, _ := newTestServer(t, true)
	pol := loadPolicyJSON(t, "POL-A")
	if resp, _ := do(t, "POST", srv.URL+"/api/v1/policies", pol, nil); resp.StatusCode != 201 {
		t.Fatalf("first create status = %d", resp.StatusCode)
	}
	resp, body := do(t, "POST", srv.URL+"/api/v1/policies", pol, nil)
	if resp.StatusCode != 409 {
		t.Fatalf("duplicate create status = %d, want 409; body=%s", resp.StatusCode, body)
	}
	if code := errorCode(t, body); code != codePolicyIDConflict {
		t.Errorf("error code = %q, want %q", code, codePolicyIDConflict)
	}
}

func TestValidatePolicy_MatchesCreate(t *testing.T) {
	srv, _ := newTestServer(t, true)

	resp, body := do(t, "POST", srv.URL+"/api/v1/policies/validate", loadPolicyJSON(t, "POL-A"), nil)
	if resp.StatusCode != 200 {
		t.Fatalf("validate valid policy = %d, want 200; body=%s", resp.StatusCode, body)
	}
	resp, body = do(t, "POST", srv.URL+"/api/v1/policies/validate", []byte(`{"apiVersion":"wrong"}`), nil)
	if resp.StatusCode != 400 || errorCode(t, body) != codeValidationFailed {
		t.Errorf("validate invalid policy = %d/%s, want 400/%s", resp.StatusCode, body, codeValidationFailed)
	}
}

func TestGetPolicy_404(t *testing.T) {
	srv, _ := newTestServer(t, true)
	resp, body := do(t, "GET", srv.URL+"/api/v1/policies/NOPE", nil, nil)
	if resp.StatusCode != 404 || errorCode(t, body) != codePolicyNotFound {
		t.Errorf("got %d/%s, want 404/%s", resp.StatusCode, body, codePolicyNotFound)
	}
}

func TestArchivePolicy_204(t *testing.T) {
	srv, _ := newTestServer(t, true)
	do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, "POL-A"), nil)
	resp, _ := do(t, "POST", srv.URL+"/api/v1/policies/POL-A/archive", nil, nil)
	if resp.StatusCode != 204 {
		t.Fatalf("archive status = %d, want 204", resp.StatusCode)
	}
	resp, _ = do(t, "GET", srv.URL+"/api/v1/policies/POL-A", nil, nil)
	if resp.StatusCode != 404 {
		t.Errorf("get archived policy = %d, want 404", resp.StatusCode)
	}
}

func TestListPolicies_Pagination(t *testing.T) {
	srv, _ := newTestServer(t, true)
	for _, id := range []string{"POL-A", "POL-B", "POL-C"} {
		if resp, b := do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, id), nil); resp.StatusCode != 201 {
			t.Fatalf("create %s: %d %s", id, resp.StatusCode, b)
		}
	}

	seen := map[string]bool{}
	cursor := ""
	for {
		url := srv.URL + "/api/v1/policies?limit=2"
		if cursor != "" {
			url += "&cursor=" + cursor
		}
		resp, body := do(t, "GET", url, nil, nil)
		if resp.StatusCode != 200 {
			t.Fatalf("list status = %d", resp.StatusCode)
		}
		var got struct {
			Policies   []policyResponse `json:"policies"`
			Pagination pagination       `json:"pagination"`
			TotalCount int              `json:"totalCount"`
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if got.TotalCount != 3 {
			t.Errorf("totalCount = %d, want 3", got.TotalCount)
		}
		for _, p := range got.Policies {
			if seen[p.ID] {
				t.Errorf("duplicate policy across pages: %s", p.ID)
			}
			seen[p.ID] = true
		}
		if got.Pagination.NextCursor == "" {
			break
		}
		cursor = got.Pagination.NextCursor
	}
	if len(seen) != 3 {
		t.Errorf("paginated %d policies, want 3", len(seen))
	}
}

// --- evaluation --------------------------------------------------------------

func TestEvaluate_NoPersist(t *testing.T) {
	srv, db := newTestServer(t, true)
	do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, "POL-LIC-001"), nil)

	resp, body := do(t, "POST", srv.URL+"/api/v1/evaluate", triggeringInputBody(t), nil)
	if resp.StatusCode != 200 {
		t.Fatalf("evaluate status = %d; body=%s", resp.StatusCode, body)
	}
	var got struct {
		Result struct {
			Violations []evaluator.Violation `json:"violations"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(got.Result.Violations) != 1 {
		t.Fatalf("violations = %d, want 1", len(got.Result.Violations))
	}

	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM violations`).Scan(&count); err != nil {
		t.Fatalf("count violations: %v", err)
	}
	if count != 0 {
		t.Errorf("violations table has %d rows, want 0 (persist not requested)", count)
	}
}

func TestEvaluate_Persist(t *testing.T) {
	srv, db := newTestServer(t, true)
	do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, "POL-LIC-001"), nil)

	resp, body := do(t, "POST", srv.URL+"/api/v1/evaluate?persist=true", triggeringInputBody(t), nil)
	if resp.StatusCode != 200 {
		t.Fatalf("evaluate status = %d; body=%s", resp.StatusCode, body)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM violations`).Scan(&count); err != nil {
		t.Fatalf("count violations: %v", err)
	}
	if count != 1 {
		t.Errorf("violations table has %d rows, want 1 (persist=true)", count)
	}
}

// --- violations --------------------------------------------------------------

func TestViolations_SuppressAndList(t *testing.T) {
	srv, _ := newTestServer(t, true)
	do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, "POL-LIC-001"), nil)
	do(t, "POST", srv.URL+"/api/v1/evaluate?persist=true", triggeringInputBody(t), nil)

	resp, body := do(t, "GET", srv.URL+"/api/v1/violations", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("list violations = %d", resp.StatusCode)
	}
	var list struct {
		Violations []violationResponse `json:"violations"`
		TotalCount int                 `json:"totalCount"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if list.TotalCount != 1 || len(list.Violations) != 1 {
		t.Fatalf("got %d violations, want 1", len(list.Violations))
	}
	id := list.Violations[0].ID

	resp, body = do(t, "POST", srv.URL+"/api/v1/violations/"+id+"/suppress",
		[]byte(`{"reason":"accepted risk"}`), nil)
	if resp.StatusCode != 204 {
		t.Fatalf("suppress = %d, want 204; body=%s", resp.StatusCode, body)
	}

	resp, body = do(t, "GET", srv.URL+"/api/v1/violations/"+id, nil, nil)
	var single struct {
		Violation violationResponse `json:"violation"`
	}
	json.Unmarshal(body, &single)
	if single.Violation.State != "suppressed" {
		t.Errorf("state = %q, want suppressed", single.Violation.State)
	}

	resp, body = do(t, "GET", srv.URL+"/api/v1/violations/nope", nil, nil)
	if resp.StatusCode != 404 || errorCode(t, body) != codeViolationNotFound {
		t.Errorf("get unknown violation = %d/%s", resp.StatusCode, body)
	}
}

// --- overrides ---------------------------------------------------------------

func createOverrideBody(policyID string) []byte {
	b, _ := json.Marshal(map[string]interface{}{
		"policyId":      policyID,
		"projectId":     "proj-1",
		"action":        "change_severity",
		"newSeverity":   "WARN",
		"justification": "internal-only project",
	})
	return b
}

func TestOverrides_CreateAndDuplicate(t *testing.T) {
	srv, _ := newTestServer(t, true)
	do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, "POL-LIC-001"), nil)

	resp, body := do(t, "POST", srv.URL+"/api/v1/overrides", createOverrideBody("POL-LIC-001"), nil)
	if resp.StatusCode != 201 {
		t.Fatalf("create override = %d, want 201; body=%s", resp.StatusCode, body)
	}

	resp, body = do(t, "POST", srv.URL+"/api/v1/overrides", createOverrideBody("POL-LIC-001"), nil)
	if resp.StatusCode != 409 || errorCode(t, body) != codeOverrideExists {
		t.Errorf("duplicate override = %d/%s, want 409/%s", resp.StatusCode, body, codeOverrideExists)
	}
}

func TestOverrides_PolicyNotFound_404(t *testing.T) {
	srv, _ := newTestServer(t, true)
	resp, body := do(t, "POST", srv.URL+"/api/v1/overrides", createOverrideBody("POL-MISSING"), nil)
	if resp.StatusCode != 404 || errorCode(t, body) != codePolicyNotFound {
		t.Errorf("override for missing policy = %d/%s, want 404/%s", resp.StatusCode, body, codePolicyNotFound)
	}
}

func TestUpdatePolicy_AffectedOverrides(t *testing.T) {
	srv, _ := newTestServer(t, true)
	do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, "POL-LIC-001"), nil)
	do(t, "POST", srv.URL+"/api/v1/overrides", createOverrideBody("POL-LIC-001"), nil)

	resp, body := do(t, "PUT", srv.URL+"/api/v1/policies/POL-LIC-001", loadPolicyJSON(t, "POL-LIC-001"), nil)
	if resp.StatusCode != 200 {
		t.Fatalf("update policy = %d; body=%s", resp.StatusCode, body)
	}
	var got struct {
		AffectedOverrides []affectedOverride `json:"affectedOverrides"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(got.AffectedOverrides) != 1 {
		t.Errorf("affectedOverrides = %d, want 1", len(got.AffectedOverrides))
	}
}

// --- idempotency -------------------------------------------------------------

func TestIdempotency_ReplaysResponse(t *testing.T) {
	srv, _ := newTestServer(t, true)
	do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, "POL-LIC-001"), nil)

	headers := map[string]string{"Idempotency-Key": "key-123"}
	body := createOverrideBody("POL-LIC-001")

	resp1, b1 := do(t, "POST", srv.URL+"/api/v1/overrides", body, headers)
	resp2, b2 := do(t, "POST", srv.URL+"/api/v1/overrides", body, headers)

	if resp1.StatusCode != 201 || resp2.StatusCode != 201 {
		t.Fatalf("statuses = %d, %d; want 201, 201 (without idempotency the retry would 409)",
			resp1.StatusCode, resp2.StatusCode)
	}
	if !bytes.Equal(b1, b2) {
		t.Errorf("idempotent retry returned a different body:\n %s\n %s", b1, b2)
	}
}

// --- audit -------------------------------------------------------------------

func TestAudit_OnlyGET(t *testing.T) {
	srv, _ := newTestServer(t, true)
	// A create generates audit rows.
	do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, "POL-A"), nil)

	resp, body := do(t, "GET", srv.URL+"/api/v1/audit", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("list audit = %d; body=%s", resp.StatusCode, body)
	}
	var got struct {
		Events []auditResponse `json:"events"`
	}
	json.Unmarshal(body, &got)
	if len(got.Events) == 0 {
		t.Error("expected at least one audit event after creating a policy")
	}

	resp, _ = do(t, "POST", srv.URL+"/api/v1/audit", []byte(`{}`), nil)
	if resp.StatusCode != 405 {
		t.Errorf("POST /audit = %d, want 405", resp.StatusCode)
	}
}

// --- authorization -----------------------------------------------------------

func TestAuth_InsufficientRole_403(t *testing.T) {
	srv, _ := newTestServer(t, true)
	// POST /policies requires policy-author; a viewer must be rejected.
	resp, body := do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, "POL-A"),
		map[string]string{"X-Role": "viewer"})
	if resp.StatusCode != 403 || errorCode(t, body) != codeForbidden {
		t.Errorf("viewer POST /policies = %d/%s, want 403/%s", resp.StatusCode, body, codeForbidden)
	}
}

func TestRequestID_Echoed(t *testing.T) {
	srv, _ := newTestServer(t, true)
	resp, _ := do(t, "GET", srv.URL+"/api/v1/health", nil,
		map[string]string{"X-Request-ID": "req-abc"})
	if got := resp.Header.Get("X-Request-ID"); got != "req-abc" {
		t.Errorf("X-Request-ID echoed = %q, want req-abc", got)
	}
}

// --- spec 11: includeDisabled / disabled-by-override ------------------------

func disableOverrideBody(policyID string) []byte {
	b, _ := json.Marshal(map[string]interface{}{
		"policyId":      policyID,
		"projectId":     "proj-1",
		"action":        "disable",
		"justification": "policy not relevant for this project",
	})
	return b
}

func loadProjectScopedPolicyJSON(t *testing.T, id, projectID string) []byte {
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
	p.Metadata.Scope.Level = "project"
	p.Metadata.Scope.ProjectID = &projectID
	out, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return out
}

func TestEvaluate_IncludeDisabled(t *testing.T) {
	srv, _ := newTestServer(t, true)
	do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, "POL-LIC-001"), nil)
	do(t, "POST", srv.URL+"/api/v1/overrides", disableOverrideBody("POL-LIC-001"), nil)

	resp, body := do(t, "POST", srv.URL+"/api/v1/evaluate?includeDisabled=true", triggeringInputBody(t), nil)
	if resp.StatusCode != 200 {
		t.Fatalf("evaluate = %d; body=%s", resp.StatusCode, body)
	}
	var got struct {
		Result struct {
			Violations         []evaluator.Violation `json:"violations"`
			DisabledByOverride []evaluator.Violation `json:"disabledByOverride"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(got.Result.Violations) != 0 {
		t.Errorf("violations should be empty (policy disabled), got %d", len(got.Result.Violations))
	}
	if len(got.Result.DisabledByOverride) != 1 {
		t.Fatalf("disabledByOverride should have 1 entry, got %d", len(got.Result.DisabledByOverride))
	}

	// Without includeDisabled the key is absent entirely.
	_, body = do(t, "POST", srv.URL+"/api/v1/evaluate", triggeringInputBody(t), nil)
	if bytes.Contains(body, []byte("disabledByOverride")) {
		t.Errorf("disabledByOverride must be absent without includeDisabled; body=%s", body)
	}
}

func TestEvaluate_PersistDoesNotPersistDisabled(t *testing.T) {
	srv, db := newTestServer(t, true)
	do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, "POL-LIC-001"), nil)
	do(t, "POST", srv.URL+"/api/v1/overrides", disableOverrideBody("POL-LIC-001"), nil)

	resp, body := do(t, "POST",
		srv.URL+"/api/v1/evaluate?persist=true&includeDisabled=true", triggeringInputBody(t), nil)
	if resp.StatusCode != 200 {
		t.Fatalf("evaluate = %d; body=%s", resp.StatusCode, body)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM violations`).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 0 {
		t.Errorf("disabled-by-override violations must not be persisted, found %d rows", count)
	}
}

func TestOverrides_Validation(t *testing.T) {
	srv, _ := newTestServer(t, true)
	do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, "POL-LIC-001"), nil)

	cases := []struct {
		name string
		body map[string]interface{}
	}{
		{"empty justification", map[string]interface{}{
			"policyId": "POL-LIC-001", "projectId": "p", "action": "disable", "justification": ""}},
		{"change_severity without newSeverity", map[string]interface{}{
			"policyId": "POL-LIC-001", "projectId": "p", "action": "change_severity", "justification": "j"}},
		{"disable with newSeverity", map[string]interface{}{
			"policyId": "POL-LIC-001", "projectId": "p", "action": "disable",
			"newSeverity": "WARN", "justification": "j"}},
		{"unknown action", map[string]interface{}{
			"policyId": "POL-LIC-001", "projectId": "p", "action": "redefine", "justification": "j"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, _ := json.Marshal(c.body)
			resp, body := do(t, "POST", srv.URL+"/api/v1/overrides", b, nil)
			if resp.StatusCode != 400 {
				t.Errorf("status = %d, want 400; body=%s", resp.StatusCode, body)
			}
		})
	}
}

func TestOverrides_RejectsProjectScopedPolicy(t *testing.T) {
	srv, _ := newTestServer(t, true)
	do(t, "POST", srv.URL+"/api/v1/policies", loadProjectScopedPolicyJSON(t, "POL-PROJ-1", "proj-1"), nil)

	resp, body := do(t, "POST", srv.URL+"/api/v1/overrides", createOverrideBody("POL-PROJ-1"), nil)
	if resp.StatusCode != 400 || errorCode(t, body) != codeOverrideNotEnt {
		t.Errorf("override on a project-scoped policy = %d/%s, want 400/%s",
			resp.StatusCode, body, codeOverrideNotEnt)
	}
}

// --- spec 12: audit filtering & evaluation.persisted ------------------------

func TestAudit_FilterByEventType(t *testing.T) {
	srv, _ := newTestServer(t, true)
	do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, "POL-A"), nil)

	resp, body := do(t, "GET", srv.URL+"/api/v1/audit?eventType=policy.created", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("list audit = %d", resp.StatusCode)
	}
	var got struct {
		Events []auditResponse `json:"events"`
	}
	json.Unmarshal(body, &got)
	if len(got.Events) == 0 {
		t.Fatal("expected at least one policy.created event")
	}
	for _, e := range got.Events {
		if e.EventType != "policy.created" {
			t.Errorf("filter leaked event type %q", e.EventType)
		}
	}
}

func TestEvaluate_PersistWritesAuditEvent(t *testing.T) {
	srv, _ := newTestServer(t, true)
	do(t, "POST", srv.URL+"/api/v1/policies", loadPolicyJSON(t, "POL-LIC-001"), nil)
	do(t, "POST", srv.URL+"/api/v1/evaluate?persist=true", triggeringInputBody(t), nil)

	resp, body := do(t, "GET", srv.URL+"/api/v1/audit?eventType=evaluation.persisted", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("list audit = %d", resp.StatusCode)
	}
	var got struct {
		Events []auditResponse `json:"events"`
	}
	json.Unmarshal(body, &got)
	if len(got.Events) != 1 {
		t.Errorf("persist=true should write one evaluation.persisted event, got %d", len(got.Events))
	}
}
