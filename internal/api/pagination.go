package api

import (
	"encoding/base64"
	"strconv"

	"github.com/gin-gonic/gin"
)

const (
	defaultLimit = 50
	maxLimit     = 500
)

// pagination is the response envelope's pagination block.
type pagination struct {
	Limit      int    `json:"limit"`
	NextCursor string `json:"nextCursor,omitempty"`
}

// parseLimit reads the ?limit query parameter, clamped to [1, maxLimit] with a
// default of defaultLimit.
func parseLimit(c *gin.Context) int {
	limit := defaultLimit
	if s := c.Query("limit"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	return limit
}

// sliceCursor encodes/decodes a simple offset cursor for in-memory pagination
// (used where the storage layer does not provide its own keyset cursor).
func encodeOffset(offset int) string {
	return base64.URLEncoding.EncodeToString([]byte(strconv.Itoa(offset)))
}

func decodeOffset(cursor string) int {
	if cursor == "" {
		return 0
	}
	b, err := base64.URLEncoding.DecodeString(cursor)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(string(b))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// paginateSlice returns the page [offset, offset+limit) of items and the next
// cursor ("" when the slice is exhausted).
func paginateSlice[T any](items []T, offset, limit int) ([]T, string) {
	if offset >= len(items) {
		return nil, ""
	}
	end := offset + limit
	if end >= len(items) {
		return items[offset:], ""
	}
	return items[offset:end], encodeOffset(end)
}
