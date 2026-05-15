package api

import (
	"github.com/gin-gonic/gin"
	"github.com/oklog/ulid/v2"
)

const headerRequestID = "X-Request-ID"

// RequestID echoes the client's X-Request-ID header, or generates one when
// absent, and exposes it on the response.
func RequestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.GetHeader(headerRequestID)
		if id == "" {
			id = ulid.Make().String()
		}
		c.Writer.Header().Set(headerRequestID, id)
		c.Set("ctx_request_id", id)
		c.Next()
	}
}
