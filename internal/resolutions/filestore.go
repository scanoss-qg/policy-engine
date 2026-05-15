package resolutions

import (
	"context"
	"os"
)

// FileStore loads resolutions from JSON files in a directory on disk. The
// directory path is configurable; production deployments point it at
// /etc/policyc/resolutions or similar.
type FileStore struct {
	dir      string
	required []string
}

// NewFileStore returns a FileStore that reads from dir and treats every
// resolution named in required as mandatory.
func NewFileStore(dir string, required []string) *FileStore {
	return &FileStore{dir: dir, required: required}
}

// Load implements ResolutionStore.
func (f *FileStore) Load(_ context.Context) (Data, error) {
	return loadFromFS(os.DirFS(f.dir), ".", f.required)
}
