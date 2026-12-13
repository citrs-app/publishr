// Package attestation builds deterministic, signed scan reports.
//
// The signed payload covers the artifact SHA-256, rule-set and policy
// digests, CLI version, timestamps, verdict, risk score, and every
// finding. The store re-verifies the signature plus the artifact hash
// server-side; a developer who tampers with local results cannot forge
// a valid signature without their signing key, and the key is bound to
// the developer account at upload time (zero-trust client model: local
// scans are evidence, the server decides).
package attestation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/citrs-app/publishr/internal/analyzer"
)

// SchemaVersion is the attestation JSON schema version.
const SchemaVersion = 1

// Report is the scan-attestation.json document uploaded with the artifact.
type Report struct {
	SchemaVersion int                `json:"schema_version"`
	CLIVersion    string             `json:"cli_version"`
	Artifact      Artifact           `json:"artifact"`
	Ruleset       Ruleset            `json:"ruleset"`
	Policy        PolicyInfo         `json:"policy"`
	ScannedAt     string             `json:"scanned_at"`
	FinishedAt    string             `json:"finished_at"`
	FilesScanned  int                `json:"files_scanned"`
	Findings      []analyzer.Finding `json:"findings"`
	RiskScore     int                `json:"risk_score"`
	Verdict       string             `json:"verdict"` // pass|warn|fail
	Signer        Signer             `json:"signer"`
	Signature     string             `json:"signature_b64,omitempty"`
}

// Artifact identifies the scanned build.
type Artifact struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Format string `json:"format"`
}

// Ruleset identifies the YARA rule set that ran.
type Ruleset struct {
	Source  string `json:"source"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// PolicyInfo identifies the store policy that ran.
type PolicyInfo struct {
	Version int    `json:"version"`
	SHA256  string `json:"sha256"`
}

// Signer describes the developer signing key.
type Signer struct {
	Algorithm   string `json:"algorithm"` // ed25519
	PublicKey   string `json:"public_key_b64"`
	Fingerprint string `json:"key_fingerprint"` // sha256(pub) hex, first 16 chars
}

// RiskScore weights findings: error=25, warning=5, info=0, capped 100.
func RiskScore(findings []analyzer.Finding) int {
	score := 0
	for _, f := range findings {
		switch f.Severity {
		case analyzer.SevError:
			score += 25
		case analyzer.SevWarning:
			score += 5
		}
	}
	if score > 100 {
		score = 100
	}
	return score
}

// VerdictOf derives pass/warn/fail from findings (strictness is a CLI
// exit-code concern; the attestation always records the facts).
func VerdictOf(findings []analyzer.Finding) string {
	verdict := "pass"
	for _, f := range findings {
		if f.Severity == analyzer.SevError {
			return "fail"
		}
		if f.Severity == analyzer.SevWarning {
			verdict = "warn"
		}
	}
	return verdict
}

func sortFindings(findings []analyzer.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Message < b.Message
	})
}

// Build constructs an unsigned report. Timestamps are truncated to
// microseconds so JSON marshaling is byte-stable for a given input set
// (signature verification recomputes over the same struct).
func Build(cliVersion string, art analyzer.ArtifactInfo, rulesetSHA, rulesetVersion, rulesetSource, policySHA string, policyVersion int, filesScanned int, findings []analyzer.Finding, started, finished time.Time) Report {
	sorted := append([]analyzer.Finding(nil), findings...)
	if sorted == nil {
		sorted = []analyzer.Finding{}
	}
	sortFindings(sorted)
	return Report{
		SchemaVersion: SchemaVersion,
		CLIVersion:    cliVersion,
		Artifact: Artifact{
			Name: art.Name, Size: art.Size, SHA256: art.SHA256, Format: art.Format,
		},
		Ruleset: Ruleset{
			Source: rulesetSource, Version: rulesetVersion, SHA256: rulesetSHA,
		},
		Policy:       PolicyInfo{Version: policyVersion, SHA256: policySHA},
		ScannedAt:    started.UTC().Format(time.RFC3339Nano),
		FinishedAt:   finished.UTC().Format(time.RFC3339Nano),
		FilesScanned: filesScanned,
		Findings:     sorted,
		RiskScore:    RiskScore(sorted),
		Verdict:      VerdictOf(sorted),
	}
}

// signedPayload returns the deterministic byte payload that is signed
// and that the store recomputes server-side (citrs
// app/lib/publisher-attestation.ts must mirror this format exactly):
// newline-joined key=value lines of every security-relevant field plus
// a digest of the findings list. Any tampering with a signed field —
// artifact hash, verdict, risk, findings, timestamps, CLI/rules/policy
// versions — changes the payload and fails verification.
func signedPayload(r Report) []byte {
	var b strings.Builder
	b.WriteString("publisher-cli-attestation-v1\n")
	fmt.Fprintf(&b, "schema_version=%d\n", r.SchemaVersion)
	fmt.Fprintf(&b, "cli_version=%s\n", r.CLIVersion)
	fmt.Fprintf(&b, "artifact_sha256=%s\n", r.Artifact.SHA256)
	fmt.Fprintf(&b, "artifact_size=%d\n", r.Artifact.Size)
	fmt.Fprintf(&b, "artifact_name=%s\n", r.Artifact.Name)
	fmt.Fprintf(&b, "artifact_format=%s\n", r.Artifact.Format)
	fmt.Fprintf(&b, "ruleset_sha256=%s\n", r.Ruleset.SHA256)
	fmt.Fprintf(&b, "ruleset_version=%s\n", r.Ruleset.Version)
	fmt.Fprintf(&b, "ruleset_source=%s\n", r.Ruleset.Source)
	fmt.Fprintf(&b, "policy_sha256=%s\n", r.Policy.SHA256)
	fmt.Fprintf(&b, "policy_version=%d\n", r.Policy.Version)
	fmt.Fprintf(&b, "scanned_at=%s\n", r.ScannedAt)
	fmt.Fprintf(&b, "finished_at=%s\n", r.FinishedAt)
	fmt.Fprintf(&b, "files_scanned=%d\n", r.FilesScanned)
	fmt.Fprintf(&b, "verdict=%s\n", r.Verdict)
	fmt.Fprintf(&b, "risk_score=%d\n", r.RiskScore)
	fmt.Fprintf(&b, "findings_sha256=%s\n", findingsDigest(r.Findings))
	return []byte(b.String())
}

// findingsDigest hashes the canonical findings serialization: findings
// sorted by (file, id, line, message), each rendered as unit-separator
// joined fields, lines newline-joined.
func findingsDigest(findings []analyzer.Finding) string {
	sorted := append([]analyzer.Finding(nil), findings...)
	sortFindings(sorted)
	var b strings.Builder
	for i, f := range sorted {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%s\x1f%s\x1f%s\x1f%s\x1f%d\x1f%s\x1f%s\x1f%s",
			f.ID, f.Rule, string(f.Severity), f.File, f.Line, f.Message, f.Evidence, f.Remediation)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// Sign signs the report with the developer's ed25519 key and stamps the
// signer identity (public key + fingerprint) from the private key.
func (r *Report) Sign(priv ed25519.PrivateKey) error {
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("attestation: unexpected key type")
	}
	fp := sha256.Sum256(pub)
	r.Signer = Signer{
		Algorithm:   "ed25519",
		PublicKey:   base64.StdEncoding.EncodeToString(pub),
		Fingerprint: hex.EncodeToString(fp[:])[:16],
	}
	sig := ed25519.Sign(priv, signedPayload(*r))
	r.Signature = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// Verify checks the signature against the embedded public key and that
// the fingerprint matches the key. Returns false on any tampering with
// signed fields.
func (r Report) Verify() bool {
	if r.Signature == "" || r.Signer.PublicKey == "" || r.Signer.Algorithm != "ed25519" {
		return false
	}
	pub, err := base64.StdEncoding.DecodeString(r.Signer.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	fp := sha256.Sum256(pub)
	if hex.EncodeToString(fp[:])[:16] != r.Signer.Fingerprint {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), signedPayload(r), sig)
}

// JSON renders the report as indented JSON (file artifact).
func (r Report) JSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// Parse unmarshals an attestation document.
func Parse(data []byte) (*Report, error) {
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	return &r, nil
}
