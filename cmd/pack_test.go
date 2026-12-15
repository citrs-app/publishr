package cmd

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/citrs-app/publishr/internal/analyzer"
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

func writeWebDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"index.html":       "<!doctype html><title>Demo</title>\n",
		"app.js":           "console.log('demo');\n",
		"assets/style.css": "body { margin: 0; }\n",
	}
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestPackWebOnlyDeterministic(t *testing.T) {
	webDir := writeWebDir(t)
	out1 := filepath.Join(t.TempDir(), "one.citrs")
	out2 := filepath.Join(t.TempDir(), "two.citrs")
	for _, out := range []string{out1, out2} {
		if _, err := packCitrus(packOptions{Name: "Web Demo", Out: out, WebDir: webDir}); err != nil {
			t.Fatalf("pack web: %v", err)
		}
	}
	b1, _ := os.ReadFile(out1)
	b2, _ := os.ReadFile(out2)
	if !bytes.Equal(b1, b2) {
		t.Fatal("web pack output is not deterministic")
	}
	zr, err := zip.OpenReader(out1)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	if len(zr.File) != 4 {
		t.Fatalf("expected citrs.json + 3 web files, got %d entries", len(zr.File))
	}
	if zr.File[0].Name != "citrs.json" {
		t.Fatalf("first entry = %q, want citrs.json", zr.File[0].Name)
	}
	for _, f := range zr.File {
		if f.Method != zip.Store {
			t.Fatalf("entry %s method = %d, want STORE (0)", f.Name, f.Method)
		}
	}
	rc, _ := zr.File[0].Open()
	var manifest map[string]any
	if err := json.NewDecoder(rc).Decode(&manifest); err != nil {
		t.Fatal(err)
	}
	rc.Close()
	web, ok := manifest["web"].(map[string]any)
	if !ok {
		t.Fatalf("web block missing: %v", manifest)
	}
	if web["entry"] != "web/index.html" || int64(web["fileCount"].(float64)) != 3 {
		t.Fatalf("unexpected web block: %v", web)
	}
	wantBytes := int64(len("<!doctype html><title>Demo</title>\n") + len("console.log('demo');\n") + len("body { margin: 0; }\n"))
	if int64(web["bytes"].(float64)) != wantBytes {
		t.Fatalf("web bytes = %v, want %d", web["bytes"], wantBytes)
	}
	if platforms, ok := manifest["platforms"].(map[string]any); !ok || len(platforms) != 0 {
		t.Fatalf("web-only package must declare empty platforms, got %v", manifest["platforms"])
	}
}

func TestPackWebRequiresIndex(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := packCitrus(packOptions{Name: "Demo", Out: filepath.Join(dir, "x.citrs"), WebDir: dir})
	if err == nil || !strings.Contains(err.Error(), "index.html") {
		t.Fatalf("expected missing-index rejection, got %v", err)
	}
}

func TestPackWebMixedWithNative(t *testing.T) {
	dir := t.TempDir()
	payload := filepath.Join(dir, "demo.AppImage")
	if err := os.WriteFile(payload, []byte("fake appimage\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "mixed.citrs")
	if _, err := packCitrus(packOptions{
		Name:     "Mixed",
		Out:      out,
		WebDir:   writeWebDir(t),
		Payloads: []packPayloadSpec{{Platform: "linux", Path: payload}},
	}); err != nil {
		t.Fatalf("pack mixed: %v", err)
	}
	zr, err := zip.OpenReader(out)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var manifest map[string]any
	rc, _ := zr.File[0].Open()
	if err := json.NewDecoder(rc).Decode(&manifest); err != nil {
		t.Fatal(err)
	}
	rc.Close()
	if _, ok := manifest["web"]; !ok {
		t.Fatalf("mixed package missing web block: %v", manifest)
	}
	if platforms, ok := manifest["platforms"].(map[string]any); !ok || platforms["linux"] == nil {
		t.Fatalf("mixed package missing linux payload: %v", manifest["platforms"])
	}
}

func TestPackWebRejectsSymlink(t *testing.T) {
	webDir := writeWebDir(t)
	target := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(target, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(webDir, "link.txt")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	_, err := packCitrus(packOptions{Name: "Demo", Out: filepath.Join(t.TempDir(), "x.citrs"), WebDir: webDir})
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}
}

func TestCheckPlatformSizeLimit(t *testing.T) {
	if err := checkPlatformSize("payload x (linux)", perPlatformMaxBytes); err != nil {
		t.Fatalf("at-limit size must pass: %v", err)
	}
	err := checkPlatformSize("payload x (linux)", perPlatformMaxBytes+1)
	if err == nil || !strings.Contains(err.Error(), "per-platform limit is 800 MiB") {
		t.Fatalf("expected per-platform rejection, got %v", err)
	}
	if publishMaxBytes != 4*perPlatformMaxBytes {
		t.Fatalf("total ceiling must be 4 platforms x 800 MiB, got %d", publishMaxBytes)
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
