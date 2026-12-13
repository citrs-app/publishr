package analyzer

import (
	"bytes"
	"fmt"
	"math"
	"regexp"
	"strings"
)

// secretPattern is one high-confidence credential detector. Evidence in
// findings is always redacted (type + 4-char prefix); the matched secret
// itself is never copied into reports or terminal output.
type secretPattern struct {
	id        string
	re        *regexp.Regexp
	sev       Severity
	remediate string
}

var secretPatterns = []secretPattern{
	{"aws-access-key-id", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), SevError,
		"Remove the AWS access key, rotate it in IAM, and load credentials from the environment or a secret manager."},
	{"aws-secret-access-key", regexp.MustCompile(`(?i)aws(.{0,20})?(secret|access)(.{0,20})?['"]?\s*[:=]\s*['"]?[A-Za-z0-9/+=]{40}['"]?`), SevError,
		"Remove the AWS secret key, rotate it, and inject it at runtime from a secret manager."},
	{"github-token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9_]{36,}\b`), SevError,
		"Revoke the GitHub token and use short-lived credentials from your CI secret store."},
	{"github-fine-grained-token", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`), SevError,
		"Revoke the GitHub token and use short-lived credentials from your CI secret store."},
	{"slack-token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`), SevError,
		"Revoke the Slack token and load it from the environment at runtime."},
	{"google-api-key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), SevError,
		"Restrict and rotate the Google API key; inject it at runtime instead of shipping it."},
	{"private-key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`), SevError,
		"Remove the private key from the artifact, rotate it, and keep keys in your OS keychain/secret manager."},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), SevWarning,
		"If this is a live token, revoke/rotate it and never ship credentials inside the app bundle."},
	{"password-assignment", regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret)\b\s*[:=]\s*['"][^'"\s]{8,}['"]`), SevError,
		"Move the password to a secret manager or environment variable; hardcoded passwords block publishing."},
	{"connection-string-password", regexp.MustCompile(`(?i)(?:Server|Data Source)=[^;]+;[^;]*(?:Password|Pwd)=[^;\s"']+`), SevError,
		"Remove credentials from the connection string; use managed identity or a secret store."},
	{"basic-auth-url", regexp.MustCompile(`\b[a-z][a-z0-9+.-]*://[^/\s:'"]+:[^/\s@'"]+@`), SevError,
		"Credentials in URLs leak into logs and bundles; use a token header from a secret store."},
}

var cleartextURLRe = regexp.MustCompile(`\bhttp://([A-Za-z0-9.-]+)(?::\d+)?(?:/[^\s"'<>]*)?`)

// benignCleartextHosts are never flagged: loopback and documentation hosts.
var benignCleartextHosts = map[string]bool{
	"localhost": true, "127.0.0.1": true, "0.0.0.0": true, "::1": true,
	"example.com": true, "example.org": true, "example.net": true,
	"www.w3.org": true, "schemas.xmlsoap.org": true,
}

// placeholderSecrets suppress password-assignment noise for obvious
// non-credentials.
var placeholderSecrets = []string{
	"changeme", "placeholder", "example", "your-", "your_", "xxxx", "****",
	"password123", "letmein", "redacted", "todo", "dummy", "test-", "test_",
}

func isPlaceholder(s string) bool {
	low := strings.ToLower(s)
	for _, p := range placeholderSecrets {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}

// redactEvidence renders a safe evidence string: detector id + first 4
// chars of the match. Never the full secret.
func redactEvidence(match string) string {
	if len(match) > 4 {
		return match[:4] + "…"
	}
	return match
}

// isTextLike reports whether data is predominantly printable text.
// Entropy scanning only applies to text-like files: compressed/encrypted
// binary regions are high-entropy by construction and would flood
// findings with false positives.
func isTextLike(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	printable := 0
	n := len(data)
	if n > 8192 {
		n = 8192
	}
	for _, b := range data[:n] {
		if b == '\n' || b == '\r' || b == '\t' || (b >= 0x20 && b < 0x7f) || b >= 0x80 {
			printable++
		}
	}
	return float64(printable)/float64(n) > 0.85
}

// shannonEntropy returns bits-per-character entropy of s.
func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	for _, r := range s {
		counts[r]++
	}
	n := float64(len([]rune(s)))
	var h float64
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

var entropyTokenRe = regexp.MustCompile(`[A-Za-z0-9+/=_-]{20,}`)

// ScanSecrets scans file bytes for hardcoded credentials, private keys,
// and cleartext endpoints. fileLabel is used in findings only.
// allowedCleartextHosts (from policy) suppresses http:// findings for
// those hosts.
func ScanSecrets(fileLabel string, data []byte, allowedCleartextHosts map[string]bool) []Finding {
	var findings []Finding
	seen := map[string]bool{}

	add := func(id string, sev Severity, line int, total int, match, remediation string) {
		key := fmt.Sprintf("%s|%s|%d|%s", id, fileLabel, line, redactEvidence(match))
		if seen[key] {
			return
		}
		seen[key] = true
		f := Finding{
			ID:          "secret-" + id,
			Rule:        id,
			Severity:    sev,
			File:        fileLabel,
			Line:        line,
			Message:     fmt.Sprintf("%s detected", humanizeSecretID(id)),
			Evidence:    redactEvidence(match),
			Remediation: remediation,
		}
		if total > 0 {
			f.Message = fmt.Sprintf("%s (%d occurrences in %s)", f.Message, total, fileLabel)
		}
		findings = append(findings, f)
	}

	for _, p := range secretPatterns {
		matches := p.re.FindAllIndex(data, -1)
		if len(matches) == 0 {
			continue
		}
		// Password assignments matching placeholders are not findings.
		if p.id == "password-assignment" || p.id == "connection-string-password" {
			filtered := matches[:0]
			for _, m := range matches {
				if !isPlaceholder(string(data[m[0]:m[1]])) {
					filtered = append(filtered, m)
				}
			}
			matches = filtered
			if len(matches) == 0 {
				continue
			}
		}
		line := bytes.Count(data[:matches[0][0]], []byte("\n")) + 1
		add(p.id, p.sev, line, len(matches), string(data[matches[0][0]:matches[0][1]]), p.remediate)
	}

	// Cleartext HTTP endpoints (policy may allow specific hosts).
	for _, m := range cleartextURLRe.FindAllSubmatchIndex(data, -1) {
		host := strings.ToLower(string(data[m[2]:m[3]]))
		if benignCleartextHosts[host] || allowedCleartextHosts[host] {
			continue
		}
		match := string(data[m[0]:m[1]])
		line := bytes.Count(data[:m[0]], []byte("\n")) + 1
		add("cleartext-http", SevWarning, line, 0, match,
			"Use HTTPS for network endpoints. If this endpoint must stay cleartext (e.g. local device API), allowlist the host in store_policy.json (allowed_cleartext_hosts).")
		break // one finding per file is enough signal
	}

	// High-entropy tokens in text-like files only.
	if isTextLike(data) {
		count := 0
		var first string
		var firstLine int
		for _, loc := range entropyTokenRe.FindAllIndex(data, -1) {
			tok := string(data[loc[0]:loc[1]])
			// Skip pure hex digests (hashes are expected in bundles)
			// and long repeated-char padding.
			if isHexDigest(tok) || strings.Count(tok, tok[:1]) > len(tok)/2 {
				continue
			}
			if shannonEntropy(tok) >= 4.5 {
				count++
				if first == "" {
					first = tok
					firstLine = bytes.Count(data[:loc[0]], []byte("\n")) + 1
				}
				if count >= 5 {
					break
				}
			}
		}
		if count > 0 {
			add("high-entropy-token", SevWarning, firstLine, count, first,
				"A high-entropy token may be an embedded credential. Remove secrets from the bundle and inject them at runtime; if it is a public identifier/hash, note it in your release notes.")
		}
	}

	return findings
}

func isHexDigest(s string) bool {
	if l := len(s); l != 32 && l != 40 && l != 64 && l != 128 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func humanizeSecretID(id string) string {
	return strings.ReplaceAll(id, "-", " ")
}
