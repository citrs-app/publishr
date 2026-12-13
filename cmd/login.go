package cmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func randB64URL(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b64url(b), nil
}

type signInResponse struct {
	User struct {
		ID    string `json:"id"`
		Email string `json:"email"`
		Name  string `json:"name,omitempty"`
	} `json:"user"`
	SessionID         string `json:"sessionId"`
	Username          string `json:"username,omitempty"`
	AppToken          string `json:"appToken,omitempty"`
	AppTokenExpiresAt int64  `json:"appTokenExpiresAt,omitempty"`
	DeviceSign        string `json:"deviceSign,omitempty"`
}

var loginDeviceSign string

var loginCmd = &cobra.Command{
	Use:   "login",
	Short: "Authenticate with the citrs store (Clerk account) via browser PKCE",
	Long: `Opens the citrs store sign-in page, completes the loopback PKCE
handoff the citrs desktop app uses (POST /api/auth/open-app/sign-in),
and stores the resulting device credential + signing key in your
publisher-cli config (mode 0600, never printed).

CI: set CITRS_DEVICE_SIGN from a one-time 'publisher-cli login' on your
machine; the CLI exchanges it for a 2-hour write token per run.`,
	Args: cobra.NoArgs,
	RunE: runLogin,
}

func runLogin(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	cfg.StoreURL = storeURL()
	out := cmd.OutOrStdout()

	if loginDeviceSign != "" {
		tok, err := refreshViaDeviceSign(cmd.Context(), storeURL(), loginDeviceSign)
		if err != nil {
			return err
		}
		cfg.DeviceSign = loginDeviceSign
		cfg.Token = tok.AppToken
		cfg.TokenExpiresAt = tok.AppTokenExpiresAt
		cfg.Username = tok.Username
		if _, err := signingKey(cfg); err != nil {
			return err
		}
		if err := saveConfig(cfg); err != nil {
			return err
		}
		printLoginOK(out, cfg)
		return nil
	}

	code, verifier, err := browserPKCEFlow(cmd.Context())
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]string{"code": code, "codeVerifier": verifier})
	req, err := http.NewRequestWithContext(cmd.Context(), http.MethodPost, storeURL()+"/api/auth/open-app/sign-in", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("exchange sign-in code: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("store sign-in failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var si signInResponse
	if err := json.Unmarshal(data, &si); err != nil {
		return err
	}
	if si.DeviceSign == "" {
		return fmt.Errorf("store did not return a device credential (preview-mode restricted account?); sign in at %s with an approved account", storeURL())
	}
	cfg.DeviceSign = si.DeviceSign
	cfg.Token = si.AppToken
	cfg.TokenExpiresAt = si.AppTokenExpiresAt
	cfg.Username = si.Username
	if _, err := signingKey(cfg); err != nil {
		return err
	}
	if err := saveConfig(cfg); err != nil {
		return err
	}
	printLoginOK(out, cfg)
	return nil
}

func printLoginOK(out io.Writer, cfg *storedConfig) {
	fp := keyFingerprint(cfg)
	if flags.JSON {
		fmt.Fprintf(out, "{\"logged_in\":true,\"username\":%q,\"store\":%q,\"key_fingerprint\":%q}\n", cfg.Username, storeURL(), fp)
		return
	}
	if cfg.Username != "" {
		fmt.Fprintln(out, renderOK("✓ Logged in to %s as %s. Device credential stored in publisher-cli config (0600).", storeURL(), cfg.Username))
	} else {
		fmt.Fprintln(out, renderOK("✓ Logged in to %s. Device credential stored in publisher-cli config (0600).", storeURL()))
	}
	if fp != "" {
		fmt.Fprintf(out, "  Attestation signing key fingerprint: %s (the store binds this key to your account on first publish)\n", fp)
	}
}

// browserPKCEFlow runs the loopback callback: starts a one-shot HTTP
// listener on 127.0.0.1, opens the store's citrs-lab popup page with a
// PKCE challenge, and returns the authorization code + verifier.
func browserPKCEFlow(ctx context.Context) (string, string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", fmt.Errorf("start loopback listener: %w", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/callback", port)

	verifier, err := randB64URL(32)
	if err != nil {
		return "", "", err
	}
	challengeBytes := sha256.Sum256([]byte(verifier))
	challenge := b64url(challengeBytes[:])
	state, err := randB64URL(16)
	if err != nil {
		return "", "", err
	}

	authURL := fmt.Sprintf("%s/auth/citrs-lab?redirect_uri=%s&code_challenge=%s&state=%s",
		storeURL(), url.QueryEscape(redirectURI), url.QueryEscape(challenge), url.QueryEscape(state))

	codeCh := make(chan string, 1)
	errCh := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("state") != state {
			errCh <- fmt.Errorf("callback state mismatch (possible CSRF); aborting login")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if e := q.Get("error"); e != "" {
			errCh <- fmt.Errorf("store sign-in error: %s", e)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		code := q.Get("code")
		if code == "" {
			errCh <- fmt.Errorf("callback missing code")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<!doctype html><title>publisher-cli</title><p>Signed in. You can close this tab and return to the terminal.</p>")
		codeCh <- code
	})
	srv := &http.Server{Handler: mux, ReadTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	fmt.Printf("Opening %s\nSign in with your citrs (Clerk) account in the browser.\n", authURL)
	openBrowser(authURL)

	select {
	case code := <-codeCh:
		return code, verifier, nil
	case err := <-errCh:
		return "", "", err
	case <-time.After(5 * time.Minute):
		return "", "", fmt.Errorf("timed out waiting for browser sign-in; re-run 'publisher-cli login'")
	case <-ctx.Done():
		return "", "", ctx.Err()
	}
}

var logoutCmd = &cobra.Command{
	Use:   "logout",
	Short: "Revoke the device credential and remove local config",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, _ := loadConfig()
		if cfg.DeviceSign != "" {
			body, _ := json.Marshal(map[string]string{"deviceSign": cfg.DeviceSign})
			req, err := http.NewRequestWithContext(cmd.Context(), http.MethodPost, storeURL()+"/api/auth/open-app/device/revoke", bytes.NewReader(body))
			if err == nil {
				req.Header.Set("Content-Type", "application/json")
				client := &http.Client{Timeout: 10 * time.Second}
				if resp, err := client.Do(req); err == nil {
					resp.Body.Close()
				}
			}
		}
		deleteStoredSecrets(defaultSecretStore())
		dir, err := configDir()
		if err != nil {
			return err
		}
		path := dir + string(os.PathSeparator) + "config.json"
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		if flags.JSON {
			fmt.Fprintln(cmd.OutOrStdout(), `{"logged_in":false}`)
			return nil
		}
		fmt.Fprintln(cmd.OutOrStdout(), renderOK("✓ Logged out. Device credential revoked and local config removed."))
		return nil
	},
}

var whoamiCmd = &cobra.Command{
	Use:   "whoami",
	Short: "Show the account the current credential belongs to",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		token, err := ensureToken(cmd.Context())
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(cmd.Context(), http.MethodGet, storeURL()+"/api/desktop/sessions", nil)
		if err != nil {
			return err
		}
		req.Header.Set("x-citrs-app-token", token)
		req.Header.Set("Accept", "application/json")
		client := &http.Client{Timeout: 15 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("contact store: %w", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("store rejected token (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		cfg, _ := loadConfig()
		if flags.JSON {
			fmt.Fprintf(cmd.OutOrStdout(), "{\"username\":%q,\"store\":%q,\"valid\":true}\n", cfg.Username, storeURL())
			return nil
		}
		if cfg.Username != "" {
			fmt.Fprintln(cmd.OutOrStdout(), renderOK("✓ Signed in as %s (%s)", cfg.Username, storeURL()))
		} else {
			fmt.Fprintln(cmd.OutOrStdout(), renderOK("✓ Token valid for %s", storeURL()))
		}
		return nil
	},
}

func init() {
	loginCmd.Flags().StringVar(&loginDeviceSign, "device-sign", "", "bootstrap from an existing device credential (CI)")
}

// openBrowser opens a URL with the platform handler. Best-effort: the
// URL is always printed first, so failure degrades to manual navigation.
func openBrowser(url string) {
	var name string
	var argv []string
	switch runtime.GOOS {
	case "darwin":
		name, argv = "open", []string{url}
	case "windows":
		name, argv = "rundll32", []string{"url.dll,FileProtocolHandler", url}
	default:
		name, argv = "xdg-open", []string{url}
	}
	_ = exec.Command(name, argv...).Start()
}
