// Command signmanifest signs ./rules-manifest.json (or $MANIFEST_PATH) with the citrs
// release Ed25519 key (env PUBLISHER_RULES_SIGNING_KEY, base64 seed;
// CI secret in citrs-app/publisher-cli). Run by
// scripts/make-rules-manifest.sh during GoReleaser releases. Without
// the env var it exits 0 and leaves the manifest unsigned (local dev;
// the CLI refuses unsigned manifests unless
// CITRS_RULES_ALLOW_UNSIGNED=1).
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	"github.com/citrs-app/publisher-cli/internal/updater"
)

func main() {
	keyB64 := os.Getenv("PUBLISHER_RULES_SIGNING_KEY")
	if keyB64 == "" {
		fmt.Fprintln(os.Stderr, "signmanifest: no PUBLISHER_RULES_SIGNING_KEY set; manifest left unsigned")
		return
	}
	seed, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil || len(seed) != ed25519.SeedSize {
		fmt.Fprintln(os.Stderr, "signmanifest: signing key must be base64 32-byte seed")
		os.Exit(1)
	}
	path := os.Getenv("MANIFEST_PATH")
	if path == "" {
		path = "rules-manifest.json"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "signmanifest:", err)
		os.Exit(1)
	}
	var m updater.Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		fmt.Fprintln(os.Stderr, "signmanifest:", err)
		os.Exit(1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	m.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, updater.ManifestPayload(m)))
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "signmanifest:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "signmanifest:", err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "signmanifest: signed", path)
}
