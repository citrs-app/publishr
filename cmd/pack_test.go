package cmd

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/citrs-app/publisher-cli/internal/analyzer"
)

func TestPackDeterministicAndValid(t *testing.T) {
	dir := t.TempDir()
	payload := filepath.Join(dir, "demo.AppImage")
	content := []byte("fake appimage payload bytes\n")
	if err := os.WriteFile(payload, content, 0o644); err != nil {
		t.Fatal(err)
	}
	out1 := filepath.Join(dir, "one.citrs")
	out2 := filepath.Join(dir, "two.citrs")
	for _, out := range []string{out1, out2} {
		if _, err := packCitrus(packOptions{
			Name:     "Demo App",
			Out:      out,
			Payloads: []packPayloadSpec{{Platform: "linux", Path: payload}},
		}); err != nil {
			t.Fatalf("pack: %v", err)
		}
	}
	b1, err := os.ReadFile(out1)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := os.ReadFile(out2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatal("pack output is not deterministic")
	}

	zr, err := zip.OpenReader(out1)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	if len(zr.File) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(zr.File))
	}
	if zr.File[0].Name != "citrs.json" {
		t.Fatalf("first entry = %q, want citrs.json", zr.File[0].Name)
	}
	for _, f := range zr.File {
		if f.Method != zip.Store {
			t.Fatalf("entry %s method = %d, want STORE (0)", f.Name, f.Method)
		}
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.NewDecoder(rc).Decode(&manifest); err != nil {
		t.Fatal(err)
	}
	rc.Close()
	platforms, ok := manifest["platforms"].(map[string]any)
	if !ok {
		t.Fatalf("platforms missing in manifest: %v", manifest)
	}
	linux, ok := platforms["linux"].(map[string]any)
	if !ok {
		t.Fatalf("linux platform missing: %v", platforms)
	}
	sha, size, err := analyzer.HashFile(payload)
	if err != nil {
		t.Fatal(err)
	}
	if linux["sha256"] != sha || int64(linux["size"].(float64)) != size {
		t.Fatalf("manifest hash/size mismatch: %v want sha=%s size=%d", linux, sha, size)
	}
	if linux["file"] != "payload/linux/demo.AppImage" {
		t.Fatalf("payload file = %v", linux["file"])
	}
}

func TestPackRejectsBadExtension(t *testing.T) {
	dir := t.TempDir()
	payload := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(payload, []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := packCitrus(packOptions{
		Name:     "Demo",
		Out:      filepath.Join(dir, "x.citrs"),
		Payloads: []packPayloadSpec{{Platform: "linux", Path: payload}},
	})
	if err == nil || !strings.Contains(err.Error(), "unsupported extension") {
		t.Fatalf("expected extension rejection, got %v", err)
	}
}

func writeTestZip(t *testing.T, path string, entries map[string]string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestEnforceCitrsGate(t *testing.T) {
	dir := t.TempDir()

	// Raw .dmg rejected with pack guidance.
	dmg := filepath.Join(dir, "app.dmg")
	if err := os.WriteFile(dmg, []byte("not a dmg"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := enforceCitrs(dmg); err == nil || !strings.Contains(err.Error(), "pack --name") {
		t.Fatalf("dmg should be rejected with pack hint, got %v", err)
	}

	// Zip without citrs.json rejected.
	plain := filepath.Join(dir, "plain.zip")
	writeTestZip(t, plain, map[string]string{"hello.txt": "hi"})
	if err := enforceCitrs(plain); err == nil {
		t.Fatal("zip without citrs.json should be rejected")
	}

	// Zip with citrs.json accepted.
	good := filepath.Join(dir, "good.citrs")
	writeTestZip(t, good, map[string]string{"citrus.json": "{}", "citrs.json": `{"format":"citrs"}`})
	if err := enforceCitrs(good); err != nil {
		t.Fatalf("valid citrs should pass gate: %v", err)
	}

	// Directory rejected.
	if err := enforceCitrs(dir); err == nil {
		t.Fatal("directory should be rejected")
	}
}
