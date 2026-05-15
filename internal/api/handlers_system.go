package api

import (
	"time"

	"github.com/gin-gonic/gin"
)

func (s *server) health(c *gin.Context) {
	c.JSON(200, gin.H{"status": "ok"})
}

// ready reports 200 once the evaluator has completed its initial reload and the
// database is reachable; 503 otherwise.
func (s *server) ready(c *gin.Context) {
	if s.deps.DB != nil {
		if err := s.deps.DB.PingContext(c.Request.Context()); err != nil {
			respondError(c, 503, codeUnavailable, "database unreachable")
			return
		}
	}
	if s.deps.Evaluator.Stats().LastReload.IsZero() {
		respondError(c, 503, codeUnavailable, "evaluator has not completed its initial reload")
		return
	}
	c.JSON(200, gin.H{"status": "ready"})
}

func (s *server) info(c *gin.Context) {
	c.JSON(200, gin.H{
		"version":     s.deps.Version,
		"buildCommit": s.deps.BuildCommit,
		"evaluator":   evaluatorInfo(s),
	})
}

func (s *server) reload(c *gin.Context) {
	if err := s.deps.Evaluator.Reload(c.Request.Context()); err != nil {
		respondError(c, 500, codeInternalError, "reload failed: "+err.Error())
		return
	}
	c.JSON(200, gin.H{"evaluator": evaluatorInfo(s)})
}

func evaluatorInfo(s *server) gin.H {
	stats := s.deps.Evaluator.Stats()
	lastReload := ""
	if !stats.LastReload.IsZero() {
		lastReload = stats.LastReload.UTC().Format(time.RFC3339)
	}
	return gin.H{
		"loadedPolicies":       stats.LoadedPolicies,
		"lastReload":           lastReload,
		"lastReloadDurationMs": stats.LastReloadDurationMS,
	}
}
