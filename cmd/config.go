package cmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// BundledRules is the embedded rules/ tree (set by package main via
// //go:embed so the binary is self-contained offline).
var BundledRules fs.FS

// storedConfig persists the store session + attestation signing key.
// The deviceSign is the long-lived credential (SHA-256 hashed at rest
// by the store; the raw value lives only here, mode 0600). It exchanges
// for 2-hour write-scoped app tokens via POST /api/auth/open-app/device
// — the same flow citrs lab's server uses (citrsAccountSession.ts).
type storedConfig struct {
	StoreURL       string `json:"store_url,omitempty"`
	Username       string `json:"username,omitempty"`
	DeviceSign     string `json:"device_sign,omitempty"`
	Token          string `json:"token,omitempty"` // current appToken (2h write scope)
	TokenExpiresAt int64  `json:"token_expires_at_ms,omitempty"`
	SignKeyB64     string `json:"sign_key_b64,omitempty"`
	PublicKeyB64   string `json:"public_key_b64,omitempty"`

	// Keyring values captured at load (not persisted). Used as fallback
	// candidates when the primary secret has been superseded server-side.
	keyringDeviceSign string `json:"-"`
	keyringSignKeyB64 string `json:"-"`
}

func configDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate config directory: %w", err)
	}
	dir := filepath.Join(base, "publishr")
	// One-time migration from the pre-rename publisher-cli config dir:
	// copy config.json so deviceSign/signing key continuity survives.
	if _, err := os.Stat(filepath.Join(dir, "config.json")); os.IsNotExist(err) {
		legacy := filepath.Join(base, "publisher-cli", "config.json")
		if legacyCfg, err := os.ReadFile(legacy); err == nil {
			_ = os.MkdirAll(dir, 0o700)
			_ = os.WriteFile(filepath.Join(dir, "config.json"), legacyCfg, 0o600)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create config directory: %w", err)
	}
	return dir, nil
}

func loadConfig() (*storedConfig, error) {
	dir, err := configDir()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return &storedConfig{}, nil
		}
		return nil, err
	}
	var cfg storedConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	hydrateSecrets(&cfg, defaultSecretStore())
	return &cfg, nil
}

func saveConfig(cfg *storedConfig) error {
	dir, err := configDir()
	if err != nil {
		return err
	}
	// Move secrets to the OS keychain when available; the copy written
	// to disk then has blank secret fields. On failure the caller's
	// cfg keeps its secrets and they land in the 0600 file (warned).
	toSave := *cfg
	persistSecrets(&toSave, defaultSecretStore())
	data, err := json.MarshalIndent(&toSave, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// signingKey returns the developer ed25519 key, generating+persisting
// one on first use. The public key is embedded in every attestation so
// the store can verify signatures server-side.
func signingKey(cfg *storedConfig) (ed25519.PrivateKey, error) {
	if cfg.SignKeyB64 != "" {
		seed, err := base64.StdEncoding.DecodeString(cfg.SignKeyB64)
		if err != nil {
			return nil, fmt.Errorf("decode signing key: %w", err)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	cfg.SignKeyB64 = base64.StdEncoding.EncodeToString(priv.Seed())
	cfg.PublicKeyB64 = base64.StdEncoding.EncodeToString(pub)
	if err := saveConfig(cfg); err != nil {
		return nil, fmt.Errorf("persist signing key: %w", err)
	}
	return priv, nil
}

type deviceTokenResponse struct {
	Username          string `json:"username"`
	SessionID         string `json:"sessionId"`
	AppToken          string `json:"appToken"`
	AppTokenExpiresAt int64  `json:"appTokenExpiresAt"`
	DeviceSign        string `json:"deviceSign,omitempty"`
}

// refreshViaDeviceSign exchanges a deviceSign for a fresh write token.
func refreshViaDeviceSign(ctx context.Context, store, deviceSign string) (*deviceTokenResponse, error) {
	body, _ := json.Marshal(map[string]string{"deviceSign": deviceSign})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(store, "/")+"/api/auth/open-app/device", bytes.NewReader(body))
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
		return nil, fmt.Errorf("store device-sign exchange failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(data)))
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

// ensureToken returns a valid write-scoped app token, refreshing via
// deviceSign when the cached token is expired/expiring (10-minute
// margin, mirroring citrs lab). CITRS_DEVICE_SIGN (CI) takes precedence.
func ensureToken(ctx context.Context) (string, error) {
	store := storeURL()
	cfg, err := loadConfig()
	if err != nil {
		return "", err
	}
	// Keyless CI: GitHub Actions OIDC exchange (when no deviceSign env).
	if os.Getenv("CITRS_DEVICE_SIGN") == "" && oidcAvailable() {
		if tok, err := exchangeViaOIDC(ctx, store); err == nil {
			cfg.Token = tok.AppToken
			cfg.TokenExpiresAt = tok.AppTokenExpiresAt
			if tok.Username != "" {
				cfg.Username = tok.Username
			}
			cfg.StoreURL = store
			if err := saveConfig(cfg); err != nil {
				return "", err
			}
			return tok.AppToken, nil
		}
		// Fall through to deviceSign/cached token paths below.
	}
	candidates := []string{}
	addCandidate := func(v string) {
		if v == "" {
			return
		}
		for _, c := range candidates {
			if c == v {
				return
			}
		}
		candidates = append(candidates, v)
	}
	if envSign := os.Getenv("CITRS_DEVICE_SIGN"); envSign != "" {
		addCandidate(envSign)
	} else {
		addCandidate(cfg.DeviceSign)
		addCandidate(cfg.keyringDeviceSign)
	}
	if len(candidates) > 0 {
		now := time.Now().UnixMilli()
		if cfg.Token != "" && cfg.TokenExpiresAt-now > 10*60*1000 && os.Getenv("CITRS_DEVICE_SIGN") == "" {
			return cfg.Token, nil
		}
		var lastErr error
		for _, cand := range candidates {
			tok, err := refreshViaDeviceSign(ctx, store, cand)
			if err == nil {
				cfg.DeviceSign = cand
				cfg.Token = tok.AppToken
				cfg.TokenExpiresAt = tok.AppTokenExpiresAt
				if tok.Username != "" {
					cfg.Username = tok.Username
				}
				cfg.StoreURL = store
				if err := saveConfig(cfg); err != nil {
					return "", err
				}
				return tok.AppToken, nil
			}
			lastErr = err
		}
		// Every stored sign was rejected: clear them locally so the
		// next login starts clean instead of retrying dead values.
		_ = defaultSecretStore().Delete(secretAccountDeviceSign)
		cfg.DeviceSign = ""
		cfg.keyringDeviceSign = ""
		_ = saveConfig(cfg)
		return "", fmt.Errorf("refresh store token: %w (run: publishr login)", lastErr)
	}
	if flags.Token != "" {
		return flags.Token, nil
	}
	if t := os.Getenv("CITRS_STORE_TOKEN"); t != "" {
		return t, nil
	}
	if cfg.Token != "" && cfg.TokenExpiresAt > time.Now().UnixMilli() {
		return cfg.Token, nil
	}
	return "", fmt.Errorf("not logged in; run: publishr login (or set CITRS_DEVICE_SIGN in CI)")
}

// keyFingerprint returns the attestation key fingerprint (sha256 of the
// public key, first 16 hex chars) shown at login/whoami so developers
// can confirm key continuity. Empty when no key exists yet.
func keyFingerprint(cfg *storedConfig) string {
	if cfg.PublicKeyB64 == "" {
		if cfg.SignKeyB64 == "" {
			return ""
		}
		seed, err := base64.StdEncoding.DecodeString(cfg.SignKeyB64)
		if err != nil || len(seed) != ed25519.SeedSize {
			return ""
		}
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		fp := sha256.Sum256(pub)
		return hex.EncodeToString(fp[:])[:16]
	}
	pub, err := base64.StdEncoding.DecodeString(cfg.PublicKeyB64)
	if err != nil {
		return ""
	}
	fp := sha256.Sum256(pub)
	return hex.EncodeToString(fp[:])[:16]
}

// ephemeralSigningKey is used for scan-only runs before login. The
// attestation is still signed (self-consistent), but publish requires
// a persisted key bound to the account, so scan output says so.
func ephemeralSigningKey() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}
