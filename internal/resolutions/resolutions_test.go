package resolutions

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// catalog is the set of required resolutions used across these tests.
var catalog = []string{"osadl-matrix", "nist-insecure-algorithms"}

const (
	osadlJSON = `{"Apache-2.0": {"GPL-2.0-only": "No", "MIT": "Yes"}}`
	nistJSON  = `{"algorithms": ["MD5", "SHA1", "DES"]}`
)

// writeResolutionDir creates a temp dir populated with the given files
// (filename -> JSON content) and returns its path.
func writeResolutionDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

func keys(d Data) []string {
	out := make([]string, 0, len(d))
	for k := range d {
		out = append(out, k)
	}
	return out
}

// --- FileStore ---------------------------------------------------------------

func TestFileStore_LoadsValidDir(t *testing.T) {
	dir := writeResolutionDir(t, map[string]string{
		"osadl-matrix.json":             osadlJSON,
		"nist-insecure-algorithms.json": nistJSON,
	})
	data, err := NewFileStore(dir, catalog).Load(context.Background())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(data) != 2 {
		t.Fatalf("expected 2 resolutions, got %d: %v", len(data), keys(data))
	}
	osadl, ok := data["osadl_matrix"].(map[string]interface{})
	if !ok {
		t.Fatalf("osadl_matrix has wrong shape: %T", data["osadl_matrix"])
	}
	apache, ok := osadl["Apache-2.0"].(map[string]interface{})
	if !ok {
		t.Fatalf("osadl_matrix[Apache-2.0] has wrong shape: %T", osadl["Apache-2.0"])
	}
	if apache["GPL-2.0-only"] != "No" {
		t.Errorf("osadl_matrix[Apache-2.0][GPL-2.0-only] = %v, want No", apache["GPL-2.0-only"])
	}
}

func TestFileStore_ErrorOnMissingRequired(t *testing.T) {
	dir := writeResolutionDir(t, map[string]string{
		"osadl-matrix.json": osadlJSON, // nist-insecure-algorithms missing
	})
	if _, err := NewFileStore(dir, catalog).Load(context.Background()); err == nil {
		t.Fatal("expected error for missing required resolution")
	}
}

func TestFileStore_ErrorOnUnparseableJSON(t *testing.T) {
	dir := writeResolutionDir(t, map[string]string{
		"osadl-matrix.json":             `{ not valid json `,
		"nist-insecure-algorithms.json": nistJSON,
	})
	if _, err := NewFileStore(dir, catalog).Load(context.Background()); err == nil {
		t.Fatal("expected error for unparseable JSON")
	}
}

func TestFileStore_SkipsAndLogsUnknownFiles(t *testing.T) {
	dir := writeResolutionDir(t, map[string]string{
		"osadl-matrix.json":             osadlJSON,
		"nist-insecure-algorithms.json": nistJSON,
		"bogus.json":                    `{"whatever": true}`,
	})

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	defer slog.SetDefault(prev)

	data, err := NewFileStore(dir, catalog).Load(context.Background())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, present := data["bogus"]; present {
		t.Error("unknown file 'bogus' should not appear in Data")
	}
	if len(data) != 2 {
		t.Errorf("expected 2 resolutions, got %d: %v", len(data), keys(data))
	}
	if !bytes.Contains(buf.Bytes(), []byte("bogus.json")) {
		t.Errorf("expected a WARN log mentioning bogus.json, got: %s", buf.String())
	}
}

func TestFileStore_SanitizesDashesToUnderscores(t *testing.T) {
	dir := writeResolutionDir(t, map[string]string{
		"osadl-matrix.json":             osadlJSON,
		"nist-insecure-algorithms.json": nistJSON,
	})
	data, err := NewFileStore(dir, catalog).Load(context.Background())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, want := range []string{"osadl_matrix", "nist_insecure_algorithms"} {
		if _, ok := data[want]; !ok {
			t.Errorf("expected sanitized key %q in Data; got %v", want, keys(data))
		}
	}
	for k := range data {
		if strings.Contains(k, "-") {
			t.Errorf("key %q still contains a dash", k)
		}
	}
}

// --- EmbeddedStore -----------------------------------------------------------

func TestEmbeddedStore_Loads(t *testing.T) {
	data, err := NewEmbeddedStore(catalog).Load(context.Background())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(data) != 2 {
		t.Fatalf("expected 2 resolutions, got %d: %v", len(data), keys(data))
	}
	if _, ok := data["osadl_matrix"].(map[string]interface{}); !ok {
		t.Errorf("osadl_matrix has wrong shape: %T", data["osadl_matrix"])
	}
	nist, ok := data["nist_insecure_algorithms"].(map[string]interface{})
	if !ok {
		t.Fatalf("nist_insecure_algorithms has wrong shape: %T", data["nist_insecure_algorithms"])
	}
	if _, ok := nist["algorithms"].([]interface{}); !ok {
		t.Errorf("nist algorithms has wrong shape: %T", nist["algorithms"])
	}
}

// --- Cross-cutting -----------------------------------------------------------

func TestStores_Coexist(t *testing.T) {
	// EmbeddedStore as bootstrap default, FileStore as override; both satisfy
	// the same ResolutionStore contract.
	dir := writeResolutionDir(t, map[string]string{
		"osadl-matrix.json":             osadlJSON,
		"nist-insecure-algorithms.json": nistJSON,
	})
	stores := []ResolutionStore{
		NewEmbeddedStore(catalog),
		NewFileStore(dir, catalog),
	}
	for i, s := range stores {
		data, err := s.Load(context.Background())
		if err != nil {
			t.Fatalf("store %d Load: %v", i, err)
		}
		if len(data) != 2 {
			t.Errorf("store %d: expected 2 resolutions, got %d", i, len(data))
		}
	}
}

func TestLoad_Idempotent(t *testing.T) {
	dir := writeResolutionDir(t, map[string]string{
		"osadl-matrix.json":             osadlJSON,
		"nist-insecure-algorithms.json": nistJSON,
	})
	fs := NewFileStore(dir, catalog)
	d1, err := fs.Load(context.Background())
	if err != nil {
		t.Fatalf("FileStore Load 1: %v", err)
	}
	d2, err := fs.Load(context.Background())
	if err != nil {
		t.Fatalf("FileStore Load 2: %v", err)
	}
	if !reflect.DeepEqual(d1, d2) {
		t.Errorf("FileStore Load not idempotent:\n d1=%v\n d2=%v", d1, d2)
	}

	es := NewEmbeddedStore(catalog)
	e1, err := es.Load(context.Background())
	if err != nil {
		t.Fatalf("EmbeddedStore Load 1: %v", err)
	}
	e2, err := es.Load(context.Background())
	if err != nil {
		t.Fatalf("EmbeddedStore Load 2: %v", err)
	}
	if !reflect.DeepEqual(e1, e2) {
		t.Error("EmbeddedStore Load not idempotent")
	}
}
