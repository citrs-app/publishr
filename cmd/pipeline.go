package cmd

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/citrs-app/publisher-cli/internal/analyzer"
	"github.com/citrs-app/publisher-cli/internal/attestation"
	"github.com/citrs-app/publisher-cli/internal/updater"
)

// exitError signals "findings already printed; exit 1 without extra noise".
type exitError struct{ msg string }

func (e *exitError) Error() string { return e.msg }

// runScanPipeline resolves rules/policy, scans the artifact, builds and
// signs the attestation, and writes it to outPath. It returns the report
// plus any updater warnings as findings.
func runScanPipeline(artifactPath, formatOverride, outPath string, publishMode bool) (*attestation.Report, []analyzer.Finding, error) {
	bundled := BundledRules
	if bundled == nil {
		return nil, nil, fmt.Errorf("bundled rules unavailable (binary built without embedded rules)")
	}
	resolved, err := updater.Resolve(flags.Offline, bundled, 15*time.Second)
	if err != nil {
		return nil, nil, fmt.Errorf("load rules/policy: %w", err)
	}

	started := time.Now()
	info, findings, filesScanned, err := analyzer.Scan(analyzer.ScanOptions{
		ArtifactPath: artifactPath,
		Format:       formatOverride,
		Policy:       resolved.Policy,
		Yara:         resolved.Engine,
		Publish:      publishMode,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("scan artifact: %w", err)
	}
	finished := time.Now()

	for _, w := range resolved.Warnings {
		findings = append(findings, analyzer.Finding{
			ID: "rules-update-warning", Rule: "rules-update", Severity: analyzer.SevWarning,
			Message:     w,
			Remediation: "Check your network connection for the next run, or publish with bundled rules by passing --offline. Scanning used the rules noted in the attestation.",
		})
	}

	// Directory artifacts (.app bundles) have no single SHA-256 until
	// packaged; refuse to attest a bare directory for publish, but
	// still report scan findings for `scan`. The digest field stays
	// empty and the verdict display says so.
	report := attestation.Build(
		Version, *info,
		resolved.RulesSHA256, resolved.RulesVersion, resolved.Source,
		resolved.PolicySHA256, resolved.Policy.Version,
		filesScanned, findings, started, finished,
	)

	priv, ephemeral, err := attestationSigningKey()
	if err != nil {
		return nil, nil, err
	}
	if err := report.Sign(priv); err != nil {
		return nil, nil, fmt.Errorf("sign attestation: %w", err)
	}
	if ephemeral {
		report.Findings = append(report.Findings, analyzer.Finding{
			ID: "ephemeral-signer", Rule: "attestation", Severity: analyzer.SevInfo,
			Message:     "Attestation signed with an ephemeral key (not logged in). Run 'publisher-cli login' so publish attestations bind to your account.",
			Remediation: "Run publisher-cli login, then re-scan before publishing.",
		})
		// Re-sign after appending so the signature covers final findings;
		// verdict/risk recomputed from the full set.
		report.RiskScore = attestation.RiskScore(report.Findings)
		report.Verdict = attestation.VerdictOf(report.Findings)
		if err := report.Sign(priv); err != nil {
			return nil, nil, fmt.Errorf("sign attestation: %w", err)
		}
	}

	data, err := report.JSON()
	if err != nil {
		return nil, nil, err
	}
	if outPath != "" {
		if err := os.WriteFile(outPath, data, 0o644); err != nil {
			return nil, nil, fmt.Errorf("write attestation %s: %w", outPath, err)
		}
	}
	return &report, report.Findings, nil
}

// attestationSigningKey returns the persisted developer key when logged
// in, else an ephemeral key (scan-only).
func attestationSigningKey() (ed25519.PrivateKey, bool, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, true, err
	}
	if cfg.SignKeyB64 != "" {
		priv, err := signingKey(cfg)
		return priv, false, err
	}
	priv, err := ephemeralSigningKey()
	return priv, true, err
}

// printFindings renders findings grouped by severity with file:line and
// remediation. Fail-fast first: errors print first.
func printFindings(findings []analyzer.Finding) {
	order := map[analyzer.Severity]int{analyzer.SevError: 0, analyzer.SevWarning: 1, analyzer.SevInfo: 2}
	sorted := append([]analyzer.Finding(nil), findings...)
	// Stable insertion by severity rank (small N).
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && order[sorted[j].Severity] < order[sorted[j-1].Severity]; j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	for _, f := range sorted {
		var icon string
		switch f.Severity {
		case analyzer.SevError:
			icon = "✗"
		case analyzer.SevWarning:
			icon = "⚠"
		default:
			icon = "ℹ"
		}
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		line := fmt.Sprintf("  %s [%s] %s", icon, f.Severity, f.Message)
		if loc != "" {
			line += " (" + loc + ")"
		}
		if f.Evidence != "" {
			line += " — " + f.Evidence
		}
		switch f.Severity {
		case analyzer.SevError:
			fmt.Fprintln(os.Stderr, renderErr("%s", line))
		case analyzer.SevWarning:
			fmt.Fprintln(os.Stderr, renderWarn("%s", line))
		default:
			fmt.Fprintln(os.Stderr, renderDim("%s", line))
		}
		if f.Remediation != "" {
			fmt.Fprintf(os.Stderr, "    fix: %s\n", f.Remediation)
		}
	}
}

// gateFailed reports whether findings fail the run under current flags.
func gateFailed(findings []analyzer.Finding) (bool, int, int) {
	errs, warns := 0, 0
	for _, f := range findings {
		switch f.Severity {
		case analyzer.SevError:
			errs++
		case analyzer.SevWarning:
			warns++
		}
	}
	return errs > 0 || (flags.Strict && warns > 0), errs, warns
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return strings.TrimSpace(s)
}
