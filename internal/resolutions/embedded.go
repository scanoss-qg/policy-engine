package resolutions

import (
	"context"
	"embed"
)

//go:embed default-resolutions/*.json
var defaultResolutions embed.FS

// EmbeddedStore loads resolutions from JSON files baked into the binary. It is
// used by single-binary CLIs, tests and local development, and as bootstrap
// defaults that a FileStore can override in production.
type EmbeddedStore struct {
	required []string
}

// NewEmbeddedStore returns an EmbeddedStore that treats every resolution named
// in required as mandatory.
func NewEmbeddedStore(required []string) *EmbeddedStore {
	return &EmbeddedStore{required: required}
}

// Load implements ResolutionStore.
func (e *EmbeddedStore) Load(_ context.Context) (Data, error) {
	return loadFromFS(defaultResolutions, "default-resolutions", e.required)
}
