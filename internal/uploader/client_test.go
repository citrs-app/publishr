package uploader

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTempArtifact(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "demo.citrs")
	if err := os.WriteFile(p, []byte("PK fake package bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func artifactDigest(t *testing.T, path string) (string, int64) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), int64(len(data))
}

func TestPublishPresignedFlow(t *testing.T) {
	var order []string
	var putChecksum string
	var initToken, commitToken string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		order = append(order, r.Method+" "+r.URL.Path)
		switch {
		case r.URL.Path == "/api/desktop/publish/init":
			initToken = r.Header.Get("x-citrs-app-token")
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			if body["categoryId"] != "cat1" {
				t.Errorf("init categoryId = %v", body["categoryId"])
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{
				"publish_id": "pub-1",
				"upload_url": srv.URL + "/upload-target",
				"project_id": "app_123",
			})
		case r.URL.Path == "/upload-target" && r.Method == http.MethodPut:
			putChecksum = r.Header.Get("x-amz-checksum-sha256")
			b, _ := io.ReadAll(r.Body)
			if string(b) != "PK fake package bytes" {
				t.Errorf("PUT body = %q", b)
			}
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/api/desktop/publish/commit":
			commitToken = r.Header.Get("x-citrs-app-token")
			var body struct {
				PublishID   string          `json:"publish_id"`
				Attestation json.RawMessage `json:"attestation"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			if body.PublishID != "pub-1" {
				t.Errorf("commit publish_id = %q", body.PublishID)
			}
			if !strings.Contains(string(body.Attestation), "demo") {
				t.Errorf("commit attestation = %s", body.Attestation)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			json.NewEncoder(w).Encode(map[string]any{
				"publish_id": "pub-1", "scan_status": "pending_scan", "project_id": "app_123",
			})
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	artifact := writeTempArtifact(t)
	sha, size := artifactDigest(t, artifact)
	c := &Client{
		StoreURL:  srv.URL,
		TokenFunc: func(ctx context.Context) (string, error) { return "test-token-xyz", nil },
	}
	res, err := c.Publish(context.Background(), PublishRequest{
		ArtifactPath:    artifact,
		AttestationJSON: []byte(`{"artifact":"demo"}`),
		ArtifactSHA256:  sha,
		ArtifactSize:    size,
		Name:            "Demo", Slug: "demo", CategoryID: "cat1",
	})
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	want := "POST /api/desktop/publish/init PUT /upload-target POST /api/desktop/publish/commit"
	if strings.Join(order, " ") != want {
		t.Fatalf("order = %v want %s", order, want)
	}
	raw, _ := hex.DecodeString(sha)
	if putChecksum != base64.StdEncoding.EncodeToString(raw) {
		t.Fatalf("checksum header = %q", putChecksum)
	}
	if initToken != "test-token-xyz" || commitToken != "test-token-xyz" {
		t.Fatalf("tokens init=%q commit=%q", initToken, commitToken)
	}
	if res.ScanID != "pub-1" || res.ScanStatus != "pending_scan" || res.ProjectID != "app_123" {
		t.Fatalf("result = %+v", res)
	}
}

func TestPublishLegacyFallbackOnInit404(t *testing.T) {
	var sawMultipart bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/desktop/publish/init":
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":"not found"}`))
		case "/api/desktop/publish":
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				t.Errorf("parse multipart: %v", err)
			}
			sawMultipart = true
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{
				"project": map[string]any{"id": "app_legacy", "slug": "demo"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := &Client{StoreURL: srv.URL, TokenFunc: func(ctx context.Context) (string, error) { return "tok", nil }}
	res, err := c.Publish(context.Background(), PublishRequest{
		ArtifactPath:    writeTempArtifact(t),
		AttestationJSON: []byte(`{}`),
		Name:            "Demo", Slug: "demo", CategoryID: "cat1",
	})
	if err != nil {
		t.Fatalf("publish legacy: %v", err)
	}
	if !sawMultipart {
		t.Fatal("legacy multipart path not taken")
	}
	if res.Project.ID != "app_legacy" {
		t.Fatalf("project id = %q", res.Project.ID)
	}
}

func TestPublishVersionTooOldOnInit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUpgradeRequired)
		w.Write([]byte(`{"error":"publisher-cli too old"}`))
	}))
	defer srv.Close()
	c := &Client{StoreURL: srv.URL, TokenFunc: func(ctx context.Context) (string, error) { return "tok", nil }}
	_, err := c.Publish(context.Background(), PublishRequest{ArtifactPath: writeTempArtifact(t), AttestationJSON: []byte("{}")})
	if err == nil || !strings.Contains(err.Error(), "below the store minimum") {
		t.Fatalf("expected ErrVersionTooOld wrapping, got %v", err)
	}
}

func TestPublishUnauthorizedOnInitNoRetry(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"bad token"}`))
	}))
	defer srv.Close()
	c := &Client{StoreURL: srv.URL, TokenFunc: func(ctx context.Context) (string, error) { return "tok", nil }}
	_, err := c.Publish(context.Background(), PublishRequest{ArtifactPath: writeTempArtifact(t), AttestationJSON: []byte("{}")})
	if err == nil {
		t.Fatal("expected unauthorized error")
	}
	if attempts != 1 {
		t.Fatalf("4xx must not retry, attempts=%d", attempts)
	}
}
