package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOIDCFetchAndExchange(t *testing.T) {
	var gotAuth, gotAudience, gotIDToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oidc-req":
			gotAuth = r.Header.Get("Authorization")
			gotAudience = r.URL.Query().Get("audience")
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"value":"jwt-123"}`))
		case "/api/desktop/auth/oidc":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			gotIDToken = body["id_token"]
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"appToken":"tok-abc","appTokenExpiresAt":999,"username":"dev"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	idToken, err := fetchGitHubOIDCToken(ctx, srv.URL+"/oidc-req", "runtime-tok", srv.URL)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if idToken != "jwt-123" {
		t.Fatalf("id token = %q", idToken)
	}
	if gotAuth != "Bearer runtime-tok" {
		t.Fatalf("auth header = %q", gotAuth)
	}
	if gotAudience != srv.URL {
		t.Fatalf("audience = %q want %s", gotAudience, srv.URL)
	}

	tok, err := exchangeOIDCAt(ctx, srv.URL, idToken)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if gotIDToken != "jwt-123" {
		t.Fatalf("store received id_token %q", gotIDToken)
	}
	if tok.AppToken != "tok-abc" || tok.Username != "dev" || tok.AppTokenExpiresAt != 999 {
		t.Fatalf("exchange response = %+v", tok)
	}
}

func TestOIDCExchangeRejectsUnlinked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":"GitHub identity not linked","code":"not_linked"}`))
	}))
	defer srv.Close()

	_, err := exchangeOIDCAt(context.Background(), srv.URL, "jwt-x")
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 error, got %v", err)
	}
}
