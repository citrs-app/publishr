package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// GitHub Actions OIDC exchange (keyless CI auth).
//
// When CITRS_DEVICE_SIGN is unset and the Actions OIDC endpoints are
// present (ACTIONS_ID_TOKEN_REQUEST_URL + ACTIONS_RUNTIME_TOKEN),
// ensureToken requests an OIDC JWT for this repo/workflow and exchanges
// it at POST /api/desktop/auth/oidc for a short-lived publish token.
// The store verifies the JWT against GitHub's JWKS and requires the
// GitHub subject to be linked to a citrs account (publisher-cli
// link-github, once, while deviceSign-authenticated). No long-lived
// secret ever sits in CI after linking.

func oidcAvailable() bool {
	return os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL") != "" &&
		os.Getenv("ACTIONS_RUNTIME_TOKEN") != ""
}

// fetchGitHubOIDCToken requests an ID token from the Actions OIDC
// endpoint for the given audience (the store origin).
func fetchGitHubOIDCToken(ctx context.Context, requestURL, runtimeToken, audience string) (string, error) {
	sep := "&"
	if !strings.Contains(requestURL, "?") {
		sep = "?"
	}
	u := requestURL + sep + "audience=" + url.QueryEscape(audience)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+runtimeToken)
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("request GitHub OIDC token: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub OIDC token request failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var out struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Value == "" {
		return "", fmt.Errorf("GitHub OIDC response missing token")
	}
	return out.Value, nil
}

// exchangeOIDCAt exchanges a GitHub OIDC JWT for a publish token.
func exchangeOIDCAt(ctx context.Context, store, idToken string) (*deviceTokenResponse, error) {
	body, _ := json.Marshal(map[string]string{"id_token": idToken})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(store, "/")+"/api/desktop/auth/oidc", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC exchange failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var out deviceTokenResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	if out.AppToken == "" {
		return nil, fmt.Errorf("store returned no app token")
	}
	return &out, nil
}

// exchangeViaOIDC runs the full GitHub-Actions OIDC -> publish token flow.
func exchangeViaOIDC(ctx context.Context, store string) (*deviceTokenResponse, error) {
	idToken, err := fetchGitHubOIDCToken(ctx,
		os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"),
		os.Getenv("ACTIONS_RUNTIME_TOKEN"),
		strings.TrimRight(store, "/"))
	if err != nil {
		return nil, err
	}
	return exchangeOIDCAt(ctx, store, idToken)
}

var linkGithubCmd = &cobra.Command{
	Use:   "link-github",
	Short: "Link this GitHub Actions identity to your citrs account (one-time)",
	Long: `Links the GitHub OIDC subject of the current Actions workflow to
your citrs account, enabling keyless CI publishing via OIDC exchange
(no CITRS_DEVICE_SIGN secret). Run once from GitHub Actions while
authenticated with a device credential (CITRS_DEVICE_SIGN), or from
any environment providing ACTIONS_ID_TOKEN_REQUEST_URL.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		_ = cfg
		token, err := ensureToken(ctx)
		if err != nil {
			return err
		}
		if !oidcAvailable() {
			return fmt.Errorf("GitHub OIDC endpoints not present (ACTIONS_ID_TOKEN_REQUEST_URL unset); link-github must run inside GitHub Actions")
		}
		idToken, err := fetchGitHubOIDCToken(ctx,
			os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"),
			os.Getenv("ACTIONS_RUNTIME_TOKEN"),
			strings.TrimRight(storeURL(), "/"))
		if err != nil {
			return err
		}
		body, _ := json.Marshal(map[string]string{"id_token": idToken})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, storeURL()+"/api/desktop/auth/link-github", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-citrs-app-token", token)
		client := &http.Client{Timeout: 15 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("link GitHub identity: %w", err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("link failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(data)))
		}
		if flags.JSON {
			fmt.Fprintln(cmd.OutOrStdout(), `{"linked":true}`)
			return nil
		}
		fmt.Fprintln(cmd.OutOrStdout(), renderOK("✓ GitHub Actions identity linked. CI can now publish via OIDC without CITRS_DEVICE_SIGN."))
		return nil
	},
}
