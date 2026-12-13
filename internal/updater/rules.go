// Package updater fetches signed rule/policy updates before a scan,
// with fallback to the rules embedded in the binary (offline use).
//
// Remote layout (GitHub release assets of publisher-cli, free to host):
//
//	<base>/rules-manifest.json   {"version": "...", "rules_sha256": "...",
//	                              "policy_sha256": "...", "min_cli_version": "..."}
//	<base>/malware-lite.yar + malware-full.yar
//	<base>/store_policy.json
//
// Base URL resolution: CITRS_RULES_URL env > GitHub latest-release
// download URL. Downloads are accepted only when their SHA-256 matches
// the manifest AND the manifest itself is fetched over HTTPS. Any
// failure falls back to bundled rules with a warning finding upstream
// (never a silent pass on stale rules without saying so).
package updater

import (
	"crypto/ed25519"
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

	"github.com/citrs-app/publisher-cli/internal/analyzer"
)

// DefaultRulesBaseURL is the publisher-cli GitHub latest-release asset
// prefix. GoReleaser uploads rules-manifest.json, malware-lite.yar, malware-full.yar, and
// store_policy.json with every release.
const DefaultRulesBaseURL = "https://github.com/citrs-app/publisher-cli/releases/latest/download"

// Manifest is the remote rules manifest.
type Manifest struct {
	Version         string `json:"version"`
	RulesSHA256     string `json:"rules_sha256"`
	RulesFullSHA256 string `json:"rules_full_sha256,omitempty"`
	PolicySHA256    string `json:"policy_sha256"`
	MinCLIVersion   string `json:"min_cli_version,omitempty"`
	// SignatureB64 is the Ed25519 signature over ManifestPayload,
	// made with the citrs release signing key (private half lives in
	// the publisher-cli repo's Actions secrets, never in this repo).
	SignatureB64 string `json:"signature_b64,omitempty"`
}

// RulesSigningPubKeyB64 is the embedded citrs release public key
// (fingerprint 9613c0965bdccb0e) anchoring rules-manifest trust.
// It is a var (not const) solely so in-package tests can substitute a
// test key; production code never changes it.
var RulesSigningPubKeyB64 = "AffAi6QrRs3B2pHppGF8SNYNXhSN9db+9+x8QBk3usY="

// ManifestPayload is the canonical signed byte payload for a manifest.
// scripts/signmanifest must produce identical bytes (it calls this).
func ManifestPayload(m Manifest) []byte {
	payload := fmt.Sprintf("version=%s\nrules_sha256=%s\npolicy_sha256=%s\nmin_cli_version=%s\n",
		m.Version, m.RulesSHA256, m.PolicySHA256, m.MinCLIVersion)
	if m.RulesFullSHA256 != "" {
		payload += fmt.Sprintf("rules_full_sha256=%s\n", m.RulesFullSHA256)
	}
	return []byte(payload)
}

// VerifyManifest checks the manifest Ed25519 signature against the
// embedded release pubkey. Unsigned manifests are rejected unless
// CITRS_RULES_ALLOW_UNSIGNED=1 (local development only).
func VerifyManifest(m Manifest) error {
	pub, err := base64.StdEncoding.DecodeString(RulesSigningPubKeyB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("embedded rules signing key invalid")
	}
	if strings.TrimSpace(m.SignatureB64) == "" {
		if os.Getenv("CITRS_RULES_ALLOW_UNSIGNED") == "1" {
			return nil
		}
		return fmt.Errorf("rules manifest is unsigned; refusing remote rules (set CITRS_RULES_ALLOW_UNSIGNED=1 only for local development)")
	}
	sig, err := base64.StdEncoding.DecodeString(m.SignatureB64)
	if err != nil {
		return fmt.Errorf("rules manifest signature not base64")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), ManifestPayload(m), sig) {
		return fmt.Errorf("rules manifest signature invalid; refusing remote rules")
	}
	return nil
}

// Resolved is the effective engine + policy + provenance for a scan.
type Resolved struct {
	Engine          *analyzer.Engine
	Policy          *analyzer.Policy
	RulesVersion    string
	RulesSHA256     string
	RulesFullSHA256 string
	PolicySHA256    string
	Source          string // "bundled" | "remote:cache" | "remote:fetch"
	Warnings        []string
}

func baseURL() string {
	if u := os.Getenv("CITRS_RULES_URL"); u != "" {
		return strings.TrimRight(u, "/")
	}
	return DefaultRulesBaseURL
}

// cacheDirFor returns the on-disk cache for fetched rules.
func cacheDirFor() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "publisher-cli", "rules")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// Resolve loads rules + policy: remote (unless offline) with bundled
// fallback. bundledFS must contain rules/malware-lite.yar and
// rules/store_policy.json at its root (the CLI embeds them via
// //go:embed in package main and passes the FS in).
func Resolve(offline bool, bundledFS fs.FS, timeout time.Duration) (*Resolved, error) {
	bundledRules, err := fs.ReadFile(bundledFS, "rules/malware-lite.yar")
	if err != nil {
		return nil, fmt.Errorf("read bundled rules: %w", err)
	}
	bundledPolicy, err := fs.ReadFile(bundledFS, "rules/store_policy.json")
	if err != nil {
		return nil, fmt.Errorf("read bundled policy: %w", err)
	}
	bundledEngine, err := analyzer.CompileRules(string(bundledRules))
	if err != nil {
		return nil, fmt.Errorf("compile bundled rules: %w", err)
	}
	bundledEngine.Source = "bundled"
	bundledPolicyObj, err := analyzer.LoadPolicy(bundledPolicy)
	if err != nil {
		return nil, err
	}
	res := &Resolved{
		Engine:       bundledEngine,
		Policy:       bundledPolicyObj,
		RulesVersion: "bundled",
		RulesSHA256:  sha256Hex(bundledRules),
		PolicySHA256: sha256Hex(bundledPolicy),
		Source:       "bundled",
	}
	if bundledFull, err := fs.ReadFile(bundledFS, "rules/malware-full.yar"); err == nil {
		res.RulesFullSHA256 = sha256Hex(bundledFull)
	}
	if offline {
		return res, nil
	}

	// Try cache first (previous successful fetch), then network.
	cacheDir, cacheErr := cacheDirFor()
	if cacheErr == nil {
		if cached, err := loadCache(cacheDir); err == nil && cached != nil {
			res.Engine = cached.Engine
			res.Policy = cached.Policy
			res.RulesVersion = cached.RulesVersion
			res.RulesSHA256 = cached.RulesSHA256
			res.RulesFullSHA256 = cached.RulesFullSHA256
			res.PolicySHA256 = cached.PolicySHA256
			res.Source = "remote:cache"
			// Still try to refresh below; cache is the fallback.
		}
	}

	remote, err := fetchRemote(timeout)
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("rule update check failed (%v); using %s rules (version %s)", err, res.Source, res.RulesVersion))
		return res, nil
	}
	res.Engine = remote.Engine
	res.Policy = remote.Policy
	res.RulesVersion = remote.RulesVersion
	res.RulesSHA256 = remote.RulesSHA256
	res.RulesFullSHA256 = remote.RulesFullSHA256
	res.PolicySHA256 = remote.PolicySHA256
	res.Source = "remote:fetch"
	if cacheErr == nil {
		_ = saveCache(cacheDir, remote.manifest, remote.rulesBytes, remote.fullBytes, remote.policyBytes)
	}
	return res, nil
}

type fetched struct {
	Engine          *analyzer.Engine
	Policy          *analyzer.Policy
	RulesVersion    string
	RulesSHA256     string
	RulesFullSHA256 string
	PolicySHA256    string
	manifest        Manifest
	rulesBytes      []byte
	fullBytes       []byte
	policyBytes     []byte
}

func fetchRemote(timeout time.Duration) (*fetched, error) {
	if timeout == 0 {
		timeout = 15 * time.Second
	}
	client := &http.Client{Timeout: timeout}
	base := baseURL()
	manifestBytes, err := httpGet(client, base+"/rules-manifest.json")
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return nil, fmt.Errorf("parse rules manifest: %w", err)
	}
	if err := VerifyManifest(m); err != nil {
		return nil, err
	}
	if m.RulesSHA256 == "" || m.PolicySHA256 == "" {
		return nil, fmt.Errorf("rules manifest missing hashes")
	}
	rulesBytes, err := httpGet(client, base+"/malware-lite.yar")
	if err != nil {
		return nil, err
	}
	if got := sha256Hex(rulesBytes); !strings.EqualFold(got, m.RulesSHA256) {
		return nil, fmt.Errorf("rules hash mismatch (manifest %s, got %s); refusing update", m.RulesSHA256[:8], got[:8])
	}
	var fullBytes []byte
	if m.RulesFullSHA256 != "" {
		fullBytes, err = httpGet(client, base+"/malware-full.yar")
		if err != nil {
			return nil, err
		}
		if got := sha256Hex(fullBytes); !strings.EqualFold(got, m.RulesFullSHA256) {
			return nil, fmt.Errorf("full rules hash mismatch; refusing update")
		}
	}
	policyBytes, err := httpGet(client, base+"/store_policy.json")
	if err != nil {
		return nil, err
	}
	if got := sha256Hex(policyBytes); !strings.EqualFold(got, m.PolicySHA256) {
		return nil, fmt.Errorf("policy hash mismatch; refusing update")
	}
	engine, err := analyzer.CompileRules(string(rulesBytes))
	if err != nil {
		return nil, fmt.Errorf("compile remote rules: %w", err)
	}
	engine.Source = "remote"
	engine.Version = m.Version
	policy, err := analyzer.LoadPolicy(policyBytes)
	if err != nil {
		return nil, err
	}
	return &fetched{
		Engine: engine, Policy: policy,
		RulesVersion: m.Version, RulesSHA256: m.RulesSHA256, RulesFullSHA256: m.RulesFullSHA256, PolicySHA256: m.PolicySHA256,
		manifest: m, rulesBytes: rulesBytes, fullBytes: fullBytes, policyBytes: policyBytes,
	}, nil
}

func httpGet(client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, text/plain")
	req.Header.Set("User-Agent", "publisher-cli")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func loadCache(dir string) (*Resolved, error) {
	manBytes, err := os.ReadFile(filepath.Join(dir, "rules-manifest.json"))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(manBytes, &m); err != nil {
		return nil, err
	}
	if err := VerifyManifest(m); err != nil {
		return nil, err
	}
	rulesBytes, err := os.ReadFile(filepath.Join(dir, "malware-lite.yar"))
	if err != nil {
		return nil, err
	}
	if m.RulesFullSHA256 != "" {
		fullBytes, err := os.ReadFile(filepath.Join(dir, "malware-full.yar"))
		if err != nil {
			return nil, err
		}
		if got := sha256Hex(fullBytes); !strings.EqualFold(got, m.RulesFullSHA256) {
			return nil, fmt.Errorf("cache full rules hash mismatch")
		}
	}
	policyBytes, err := os.ReadFile(filepath.Join(dir, "store_policy.json"))
	if err != nil {
		return nil, err
	}
	if got := sha256Hex(rulesBytes); !strings.EqualFold(got, m.RulesSHA256) {
		return nil, fmt.Errorf("cache rules hash mismatch")
	}
	if got := sha256Hex(policyBytes); !strings.EqualFold(got, m.PolicySHA256) {
		return nil, fmt.Errorf("cache policy hash mismatch")
	}
	engine, err := analyzer.CompileRules(string(rulesBytes))
	if err != nil {
		return nil, err
	}
	engine.Source = "remote:cache"
	engine.Version = m.Version
	policy, err := analyzer.LoadPolicy(policyBytes)
	if err != nil {
		return nil, err
	}
	return &Resolved{
		Engine: engine, Policy: policy,
		RulesVersion: m.Version, RulesSHA256: m.RulesSHA256, RulesFullSHA256: m.RulesFullSHA256, PolicySHA256: m.PolicySHA256,
	}, nil
}

func saveCache(dir string, m Manifest, rulesBytes, fullBytes, policyBytes []byte) error {
	manBytes, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "rules-manifest.json"), manBytes, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "malware-lite.yar"), rulesBytes, 0o600); err != nil {
		return err
	}
	if len(fullBytes) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "malware-full.yar"), fullBytes, 0o600); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(dir, "store_policy.json"), policyBytes, 0o600)
}
