package uploader

import (
	"context"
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

func TestPublishHappyPath(t *testing.T) {
	var gotToken, gotPath string
	var fields map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("x-citrs-app-token")
		gotPath = r.URL.Path
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("parse multipart: %v", err)
		}
		fields = map[string]string{}
		for k, vs := range r.MultipartForm.Value {
			if len(vs) > 0 {
				fields[k] = vs[0]
			}
		}
		f, _, err := r.FormFile("files")
		if err != nil {
			t.Errorf("files field: %v", err)
		} else {
			b, _ := io.ReadAll(f)
			if string(b) != "PK fake package bytes" {
				t.Errorf("artifact bytes mismatch: %q", b)
			}
		}
		f2, _, err := r.FormFile("attestation")
		if err != nil {
			t.Errorf("attestation field: %v", err)
		} else {
			b, _ := io.ReadAll(f2)
			if !strings.Contains(string(b), "scan-attestation") && !strings.Contains(string(b), "demo") {
				t.Errorf("attestation body unexpected: %q", b)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{
			"project": map[string]any{"id": "app_123", "slug": "demo"},
			"url":     "https://sparkua.me/app/app_123/demo",
		})
	}))
	defer srv.Close()

	c := &Client{
		StoreURL:  srv.URL,
		TokenFunc: func(ctx context.Context) (string, error) { return "test-token-xyz", nil },
	}
	res, err := c.Publish(context.Background(), PublishRequest{
		ArtifactPath:    writeTempArtifact(t),
		AttestationJSON: []byte(`{"artifact":"demo"}`),
		Name:            "Demo", Slug: "demo", CategoryID: "cat1",
	})
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	if res.Project.ID != "app_123" {
		t.Fatalf("project id = %q", res.Project.ID)
	}
	if gotToken != "test-token-xyz" {
		t.Fatalf("token header = %q", gotToken)
	}
	if gotPath != "/api/desktop/publish" {
		t.Fatalf("path = %q", gotPath)
	}
	if fields["categoryId"] != "cat1" {
		t.Fatalf("categoryId field = %q (%v)", fields["categoryId"], fields)
	}
}

func TestPublishVersionTooOld(t *testing.T) {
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

func TestPublishUnauthorized(t *testing.T) {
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
