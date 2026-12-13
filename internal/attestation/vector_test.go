package attestation

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/babAdamino/publisher-cli/internal/analyzer"
)

// TestCrossLanguageVector emits a fixed signed payload + signature for
// offline verification by the TypeScript mirror implementation
// (citrs app/lib/publisher-attestation.ts). Run:
//
//	go test ./internal/attestation/ -run TestCrossLanguageVector -v
func TestCrossLanguageVector(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	started := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	report := Build("v0.1.0",
		analyzer.ArtifactInfo{Name: "demo.citrs", Size: 1234, SHA256: "abc123def456", Format: "citrs"},
		"rulesha256value", "bundled", "bundled", "policysha256", 1,
		2, []analyzer.Finding{
			{ID: "yara-EICAR", Rule: "EICAR", Severity: analyzer.SevWarning, File: "a.txt", Line: 3, Message: "test hit", Evidence: "X5O!", Remediation: "remove it"},
		}, started, started.Add(2*time.Second))
	if err := report.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if !report.Verify() {
		t.Fatal("self-verify failed")
	}
	fmt.Printf("VECTOR_PAYLOAD_B64=%s\n", base64.StdEncoding.EncodeToString(signedPayload(report)))
	fmt.Printf("VECTOR_PUBKEY_B64=%s\n", report.Signer.PublicKey)
	fmt.Printf("VECTOR_SIGNATURE_B64=%s\n", report.Signature)
	fmt.Printf("VECTOR_FINGERPRINT=%s\n", report.Signer.Fingerprint)
	fmt.Printf("VECTOR_FINDINGS=%s\n", findingsDigest(report.Findings))
}
