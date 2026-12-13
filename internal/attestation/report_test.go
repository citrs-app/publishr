package attestation

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/babAdamino/publisher-cli/internal/analyzer"
)

func sampleReport(t *testing.T, findings []analyzer.Finding) (Report, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	report := Build("v1.2.3",
		analyzer.ArtifactInfo{Name: "demo.citrs", Size: 1234, SHA256: "abc123", Format: "citrs"},
		"rulesha", "v2026.1", "bundled", "polsha", 1,
		3, findings, started, started.Add(time.Second))
	if err := report.Sign(priv); err != nil {
		t.Fatal(err)
	}
	return report, priv
}

func TestSignVerifyRoundTrip(t *testing.T) {
	report, _ := sampleReport(t, []analyzer.Finding{
		{ID: "x", Rule: "x", Severity: analyzer.SevWarning, Message: "careful", File: "a.txt"},
	})
	if !report.Verify() {
		t.Fatal("expected valid signature")
	}
	if report.Verdict != "warn" || report.RiskScore != 5 {
		t.Fatalf("verdict/risk wrong: %s/%d", report.Verdict, report.RiskScore)
	}
	if report.Signer.Fingerprint == "" || report.Signature == "" {
		t.Fatal("signer fields missing")
	}
}

func TestTamperDetected(t *testing.T) {
	report, _ := sampleReport(t, nil)
	if report.Verdict != "pass" {
		t.Fatalf("clean report should pass, got %s", report.Verdict)
	}
	report.Findings = append(report.Findings, analyzer.Finding{
		ID: "hidden", Rule: "hidden", Severity: analyzer.SevInfo, Message: "sneaky",
	})
	if report.Verify() {
		t.Fatal("tampered report must fail verification")
	}
	report2, _ := sampleReport(t, nil)
	report2.Artifact.SHA256 = "deadbeef"
	if report2.Verify() {
		t.Fatal("artifact hash tamper must fail verification")
	}
}

func TestRiskScoreAndVerdict(t *testing.T) {
	findings := []analyzer.Finding{
		{Severity: analyzer.SevError}, {Severity: analyzer.SevError},
		{Severity: analyzer.SevWarning}, {Severity: analyzer.SevInfo},
	}
	if got := RiskScore(findings); got != 55 {
		t.Fatalf("risk = %d, want 55", got)
	}
	if got := VerdictOf(findings); got != "fail" {
		t.Fatalf("verdict = %s, want fail", got)
	}
	many := make([]analyzer.Finding, 10)
	for i := range many {
		many[i].Severity = analyzer.SevError
	}
	if got := RiskScore(many); got != 100 {
		t.Fatalf("risk cap = %d, want 100", got)
	}
}
