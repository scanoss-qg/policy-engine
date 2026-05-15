// Package api is the HTTP layer: a gin router, middlewares, and handlers
// implementing the contract in spec/09-rest-api.md.
package api

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"io"
	"log/slog"
	"sync"

	"github.com/gin-gonic/gin"

	"github.com/scanoss/policy-engine/internal/evaluator"
	"github.com/scanoss/policy-engine/internal/storage"
)

// Deps are the collaborators the API handlers need. The bootstrap constructs
// them and passes them to NewRouter.
type Deps struct {
	Evaluator   evaluator.Evaluator
	Policies    storage.PolicyRepository
	Violations  storage.ViolationRepository
	Overrides   storage.OverrideRepository
	Audit       storage.AuditReader // GET /audit
	AuditLog    storage.AuditLogger // handler-written events (e.g. policy.updated_with_active_overrides)
	DB          *sql.DB             // used by /ready for a connectivity probe
	Logger      *slog.Logger
	Version     string
	BuildCommit string
	// AuditEvaluations enables the opt-in evaluation.executed audit event.
	AuditEvaluations bool
}

type server struct {
	deps Deps
	idem *idempotencyStore
}

// NewRouter wires the full API onto a gin engine.
func NewRouter(deps Deps) *gin.Engine {
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	s := &server{deps: deps, idem: newIdempotencyStore()}

	r := gin.New()
	r.HandleMethodNotAllowed = true // registered path + wrong method -> 405
	r.Use(gin.Recovery(), RequestID())

	// Liveness/readiness: no authentication.
	r.GET("/api/v1/health", s.health)
	r.GET("/api/v1/ready", s.ready)

	v1 := r.Group("/api/v1")
	v1.Use(NoopAuth())

	// Catalogs.
	v1.GET("/catalogs", RequireRole(roleViewer), s.catalogs)
	v1.GET("/catalogs/subjects", RequireRole(roleViewer), s.catalogSubjects)
	v1.GET("/catalogs/operators", RequireRole(roleViewer), s.catalogOperators)
	v1.GET("/catalogs/resolutions", RequireRole(roleViewer), s.catalogResolutions)

	// Policies.
	v1.GET("/policies", RequireRole(roleViewer), s.listPolicies)
	v1.POST("/policies", RequireRole(rolePolicyAuthor), s.idempotent(s.createPolicy))
	v1.POST("/policies/validate", RequireRole(rolePolicyAuthor), s.validatePolicy)
	v1.GET("/policies/:id", RequireRole(roleViewer), s.getPolicy)
	v1.PUT("/policies/:id", RequireRole(rolePolicyAuthor), s.idempotent(s.updatePolicy))
	v1.GET("/policies/:id/versions", RequireRole(roleViewer), s.listPolicyVersions)
	v1.GET("/policies/:id/versions/:version", RequireRole(roleViewer), s.getPolicyVersion)
	v1.POST("/policies/:id/archive", RequireRole(rolePolicyAuthor), s.archivePolicy)

	// Evaluation.
	v1.POST("/evaluate", RequireRole(roleViewer), s.evaluate)

	// Violations.
	v1.GET("/violations", RequireRole(roleViewer), s.listViolations)
	v1.GET("/violations/:id", RequireRole(roleViewer), s.getViolation)
	v1.POST("/violations/:id/suppress", RequireRole(rolePolicyAuthor), s.suppressViolation)
	v1.POST("/violations/:id/resolve", RequireRole(rolePolicyAuthor), s.resolveViolation)

	// Overrides.
	v1.POST("/overrides", RequireRole(rolePolicyAuthor), s.idempotent(s.createOverride))
	v1.GET("/overrides", RequireRole(roleViewer), s.listOverrides)
	v1.GET("/overrides/:id", RequireRole(roleViewer), s.getOverride)
	v1.POST("/overrides/:id/revoke", RequireRole(rolePolicyAuthor), s.revokeOverride)

	// Audit (read-only).
	v1.GET("/audit", RequireRole(roleViewer), s.listAudit)
	v1.GET("/audit/:id", RequireRole(roleViewer), s.getAudit)

	// System.
	v1.GET("/info", RequireRole(roleViewer), s.info)
	v1.POST("/reload", RequireRole(roleAdmin), s.reload)

	return r
}

// --- idempotency -------------------------------------------------------------

type idempotencyRecord struct {
	bodyHash string
	status   int
	body     []byte
}

type idempotencyStore struct {
	mu sync.Mutex
	m  map[string]idempotencyRecord
}

func newIdempotencyStore() *idempotencyStore {
	return &idempotencyStore{m: make(map[string]idempotencyRecord)}
}

// idempotent wraps a mutating handler so that, when the client supplies an
// Idempotency-Key header, a retry with the same key replays the original
// response and a retry with a different body is rejected with 422.
func (s *server) idempotent(h gin.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		key := c.GetHeader("Idempotency-Key")
		if key == "" {
			h(c)
			return
		}

		raw, _ := io.ReadAll(c.Request.Body)
		c.Request.Body = io.NopCloser(bytes.NewReader(raw))
		sum := sha256.Sum256(raw)
		bodyHash := hex.EncodeToString(sum[:])

		s.idem.mu.Lock()
		rec, found := s.idem.m[key]
		s.idem.mu.Unlock()
		if found {
			if rec.bodyHash != bodyHash {
				respondError(c, 422, codeIdempotencyConflict,
					"Idempotency-Key reused with a different request body")
				return
			}
			c.Data(rec.status, "application/json; charset=utf-8", rec.body)
			c.Abort()
			return
		}

		cap := &captureWriter{ResponseWriter: c.Writer, buf: &bytes.Buffer{}}
		c.Writer = cap
		h(c)

		s.idem.mu.Lock()
		s.idem.m[key] = idempotencyRecord{
			bodyHash: bodyHash,
			status:   c.Writer.Status(),
			body:     cap.buf.Bytes(),
		}
		s.idem.mu.Unlock()
	}
}

// captureWriter tees the response body so the idempotency layer can replay it.
type captureWriter struct {
	gin.ResponseWriter
	buf *bytes.Buffer
}

func (w *captureWriter) Write(b []byte) (int, error) {
	w.buf.Write(b)
	return w.ResponseWriter.Write(b)
}

func (w *captureWriter) WriteString(s string) (int, error) {
	w.buf.WriteString(s)
	return w.ResponseWriter.WriteString(s)
}
