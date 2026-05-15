// Package resolutions loads external reference data (license compatibility
// matrices, lists of insecure algorithms) into the shape OPA's in-memory store
// ingests at the top level.
package resolutions

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"path"
	"strings"
)

// Data is the shape ingested by OPA's inmem store at the top level. Keys are
// sanitized resolution identifiers, matching what the compiler emits in Rego.
type Data map[string]interface{}

// ResolutionStore loads all required resolutions in a single call. The
// evaluator calls Load during Reload and mounts the result as OPA's data store.
type ResolutionStore interface {
	Load(ctx context.Context) (Data, error)
}

// sanitize converts a resolution identifier to a Rego-safe key by replacing
// dashes with underscores ("osadl-matrix" -> "osadl_matrix"). This MUST agree
// with the compiler's resolution-name sanitization.
func sanitize(name string) string {
	return strings.ReplaceAll(name, "-", "_")
}

// loadFromFS reads every "<name>.json" file under root in fsys. Files whose
// name is in required are parsed and added to the result under the sanitized
// key; files not in required are logged at WARN and skipped. It returns an
// error if a required resolution is missing or fails to parse.
func loadFromFS(fsys fs.FS, root string, required []string) (Data, error) {
	want := make(map[string]bool, len(required))
	for _, r := range required {
		want[r] = true
	}

	entries, err := fs.ReadDir(fsys, root)
	if err != nil {
		return nil, fmt.Errorf("resolutions: read dir %q: %w", root, err)
	}

	out := make(Data, len(required))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".json")
		if !want[name] {
			slog.Warn("resolutions: skipping unknown file (not in catalog)", "file", e.Name())
			continue
		}
		raw, err := fs.ReadFile(fsys, path.Join(root, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("resolutions: read %q: %w", e.Name(), err)
		}
		var parsed interface{}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("resolutions: parse %q: %w", e.Name(), err)
		}
		out[sanitize(name)] = parsed
	}

	for _, r := range required {
		if _, ok := out[sanitize(r)]; !ok {
			return nil, fmt.Errorf("resolutions: required resolution %q is missing", r)
		}
	}
	return out, nil
}
