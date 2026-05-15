package api

import "github.com/gin-gonic/gin"

// Context keys for the authenticated identity and role.
const (
	ctxActor = "ctx_actor"
	ctxRole  = "ctx_role"
)

// Canonical roles, ordered by privilege.
const (
	roleViewer       = "viewer"
	rolePolicyAuthor = "policy-author"
	roleAdmin        = "admin"
)

var roleRank = map[string]int{
	roleViewer:       1,
	rolePolicyAuthor: 2,
	roleAdmin:        3,
}

// NoopAuth is the development/test authentication middleware. Per spec 09 the
// real auth mechanism is the deployer's responsibility; this no-op never
// rejects a request. It seeds the context identity from the optional X-Actor
// and X-Role headers, defaulting to actor=anonymous, role=admin, so role-based
// authorization (RequireRole) stays exercisable in tests.
func NoopAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		actor := c.GetHeader("X-Actor")
		if actor == "" {
			actor = "anonymous"
		}
		role := c.GetHeader("X-Role")
		if _, ok := roleRank[role]; !ok {
			role = roleAdmin
		}
		c.Set(ctxActor, actor)
		c.Set(ctxRole, role)
		c.Next()
	}
}

// RequireRole aborts with 403 when the request's role is below min.
func RequireRole(min string) gin.HandlerFunc {
	return func(c *gin.Context) {
		role, _ := c.Get(ctxRole)
		current, _ := role.(string)
		if roleRank[current] < roleRank[min] {
			respondError(c, 403, codeForbidden,
				"role "+current+" is not permitted; requires "+min)
			return
		}
		c.Next()
	}
}

// actorOf returns the authenticated actor identity for audit attribution.
func actorOf(c *gin.Context) string {
	if v, ok := c.Get(ctxActor); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return "anonymous"
}
