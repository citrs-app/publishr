package analyzer

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Policy is the store policy document (rules/store_policy.json). The
// server keeps the authoritative copy; the CLI fetches the same file
// (updater) so local failures match server rejection reasons.
type Policy struct {
	Version                 int      `json:"version"`
	MinCLIVersion           string   `json:"min_cli_version,omitempty"`
	BannedEntitlements      []string `json:"banned_entitlements,omitempty"`
	BannedStrings           []string `json:"banned_strings,omitempty"`
	RequireSignatureMacOS   bool     `json:"require_signature_macos,omitempty"`
	RequireSignatureWindows bool     `json:"require_signature_windows,omitempty"`
	UnsignedSeverity        string   `json:"unsigned_severity,omitempty"` // warning|error
	AllowedCleartextHosts   []string `json:"allowed_cleartext_hosts,omitempty"`
}

// DefaultPolicy is used when no policy file is available (offline
// first-run). It mirrors rules/store_policy.json.
func DefaultPolicy() *Policy {
	return &Policy{
		Version:          1,
		UnsignedSeverity: "warning",
		BannedEntitlements: []string{
			"com.apple.security.cs.disable-library-validation",
			"com.apple.security.cs.allow-unsigned-executable-memory",
			"com.apple.security.cs.disable-executable-page-protection",
			"com.apple.security.get-task-allow",
		},
	}
}

// LoadPolicy parses store_policy.json bytes.
func LoadPolicy(data []byte) (*Policy, error) {
	var p Policy
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	if p.UnsignedSeverity == "" {
		p.UnsignedSeverity = "warning"
	}
	return &p, nil
}

func unsignedSeverity(policy *Policy, required bool) Severity {
	if required {
		return SevError
	}
	if policy != nil && policy.UnsignedSeverity == "error" {
		return SevError
	}
	return SevWarning
}

// --- citrs package validation ---
// Manifest shape mirrors apps/desktop/src/citrsPackage.ts:
// {format:"citrs", version:1, kind?:"package", app:{name,slug},
//  platforms:{windows|macos|linux:{file,name?,size,sha256}}}

type citrsPayload struct {
	File   string `json:"file"`
	Name   string `json:"name,omitempty"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type citrsManifest struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	Kind    string `json:"kind,omitempty"`
	App     struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
	} `json:"app"`
	Platforms map[string]*citrsPayload `json:"platforms"`
	// Web is the static web bundle emitted by citrs lab's app pipeline
	// (appPackage.ts) as `web: {entry, fileCount, bytes}` with payload
	// files under `web/`. A web-only package legitimately declares no
	// platform payloads; the store serves `web/` instead of installing.
	Web *citrsWebPayload `json:"web,omitempty"`
}

type citrsWebPayload struct {
	Entry     string `json:"entry"`
	FileCount int64  `json:"fileCount,omitempty"`
	Bytes     int64  `json:"bytes,omitempty"`
}

var payloadExtensions = map[string][]string{
	"macos":   {".dmg", ".pkg", ".mpkg", ".app"},
	"windows": {".exe", ".msi"},
	"linux":   {".appimage", ".deb", ".rpm", ".sh"},
}

// PayloadExtensionsFor returns the allowed payload extensions for a
// citrs platform ("macos" | "windows" | "linux"), mirroring
// supportedPayloadExtension in citrs lab's citrsPackage.ts.
func PayloadExtensionsFor(platform string) ([]string, bool) {
	exts, ok := payloadExtensions[platform]
	return exts, ok
}

var sha256HexRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

func checkCitrsPackage(baseDir string, files []string, info *ArtifactInfo) []Finding {
	var findings []Finding
	raw, err := os.ReadFile(filepath.Join(baseDir, "citrs.json"))
	if err != nil {
		return []Finding{{
			ID: "citrs-manifest-missing", Rule: "citrs-manifest", Severity: SevError,
			Message:     ".citrs package has no root citrs.json manifest",
			Remediation: "Rebuild the package with the citrs packer (scripts/citrs-pack.mjs) so citrs.json sits at the archive root, then re-run scan.",
		}}
	}
	if len(raw) > 256*1024 {
		findings = append(findings, Finding{
			ID: "citrs-manifest-oversized", Rule: "citrs-manifest", Severity: SevError,
			Message:     fmt.Sprintf("citrs.json is %d bytes (installer cap 256 KiB)", len(raw)),
			Remediation: "Remove oversized fields from citrs.json (keep format, version, kind, app, platforms only) and repack.",
		})
	}
	var m citrsManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return append(findings, Finding{
			ID: "citrs-manifest-invalid", Rule: "citrs-manifest", Severity: SevError,
			Message:     fmt.Sprintf("citrs.json is not valid JSON: %v", err),
			Remediation: "Fix citrs.json syntax (trailing commas are not allowed) and repack the .citrs package.",
		})
	}
	add := func(id, msg, fix string) {
		findings = append(findings, Finding{ID: id, Rule: "citrs-manifest", Severity: SevError, File: "citrs.json", Message: msg, Remediation: fix})
	}
	if m.Format != "citrs" || m.Version != 1 {
		add("citrs-manifest-version", fmt.Sprintf("manifest format=%q version=%d; installer requires format \"citrs\", version 1", m.Format, m.Version),
			"Set \"format\": \"citrs\" and \"version\": 1 in citrs.json and repack.")
	}
	if m.Kind != "" && m.Kind != "package" {
		add("citrs-manifest-kind", fmt.Sprintf("manifest kind=%q; installer requires kind \"package\" (or omitted)", m.Kind),
			"Set \"kind\": \"package\" in citrs.json and repack.")
	}
	if strings.TrimSpace(m.App.Name) == "" {
		add("citrs-manifest-app", "manifest app.name is empty",
			"Set app.name in citrs.json to your app's display name and repack.")
	}
	if strings.TrimSpace(m.App.Slug) == "" {
		findings = append(findings, Finding{
			ID: "citrs-manifest-slug", Rule: "citrs-manifest", Severity: SevWarning, File: "citrs.json",
			Message:     "manifest app.slug is empty (store URLs use the slug)",
			Remediation: "Set app.slug to a lowercase kebab-case slug (e.g. \"my-app\") and repack.",
		})
	}
	if len(m.Platforms) == 0 && m.Web == nil {
		add("citrs-manifest-platforms", "manifest declares no platform payloads and no web bundle",
			"Add at least one platforms.<os> entry pointing at payload/<os>/<file>, or a web entry point (web/index.html), and repack.")
	}
	if m.Web != nil {
		findings = append(findings, checkWebBundle(baseDir, files, m.Web)...)
	}
	for platform, p := range m.Platforms {
		allowed, known := payloadExtensions[platform]
		if !known {
			findings = append(findings, Finding{
				ID: "citrs-manifest-platform", Rule: "citrs-manifest", Severity: SevWarning, File: "citrs.json",
				Message:     fmt.Sprintf("unknown platform key %q (installer knows windows, macos, linux)", platform),
				Remediation: "Rename the platform key to windows, macos, or linux and repack.",
			})
			continue
		}
		if p == nil {
			continue
		}
		prefix := "payload/" + platform + "/"
		if !strings.HasPrefix(p.File, prefix) {
			add("citrs-payload-path", fmt.Sprintf("%s payload file %q must live under %s", platform, p.File, prefix),
				fmt.Sprintf("Move the %s payload to %s<name> in the archive, update citrs.json, and repack.", platform, prefix))
			continue
		}
		extOK := false
		for _, e := range allowed {
			if strings.HasSuffix(strings.ToLower(p.File), e) {
				extOK = true
				break
			}
		}
		if !extOK {
			add("citrs-payload-ext", fmt.Sprintf("%s payload %q has an unsupported extension for %s (allowed: %s)", platform, p.File, platform, strings.Join(allowed, ", ")),
				"Rename/wrap the payload with a supported extension (a bare extensionless binary is rejected on every OS) and repack.")
		}
		entryPath := filepath.Join(baseDir, filepath.FromSlash(p.File))
		st, err := os.Stat(entryPath)
		if err != nil {
			add("citrs-payload-missing", fmt.Sprintf("%s payload %s is declared but missing from the archive", platform, p.File),
				"Include the payload file in the .citrs archive (or remove the platforms entry) and repack.")
			continue
		}
		if st.Size() != p.Size {
			add("citrs-payload-size", fmt.Sprintf("%s payload size mismatch: manifest %d vs archive %d", platform, p.Size, st.Size()),
				"Regenerate citrs.json from the actual payload bytes (size + sha256) and repack.")
		}
		if !sha256HexRe.MatchString(p.SHA256) {
			add("citrs-payload-sha", fmt.Sprintf("%s payload sha256 %q is not 64 hex chars", platform, p.SHA256),
				"Set the lowercase hex SHA-256 of the payload file in citrs.json and repack.")
			continue
		}
		actual, _, err := HashFile(entryPath)
		if err != nil {
			add("citrs-payload-hash-error", fmt.Sprintf("cannot hash %s payload: %v", platform, err), "Ensure the archive is readable and re-run scan.")
			continue
		}
		if !strings.EqualFold(actual, p.SHA256) {
			add("citrs-payload-hash", fmt.Sprintf("%s payload SHA-256 mismatch (manifest %s…, actual %s…)", platform, p.SHA256[:8], actual[:8]),
				"The payload bytes changed after citrs.json was written. Regenerate size+sha256 from the final payload and repack.")
		}
	}
	return findings
}

// --- web bundle validation ---
// The web lane mirrors citrs lab's app pipeline: payloads live under
// `web/`, the manifest declares the entry point plus file count and
// total bytes. Integrity mismatches are errors (the manifest no longer
// describes the bytes, exactly like a payload size/sha mismatch);
// dangerous sinks in shipped text are warnings — legitimate bundles
// rarely need them, and the secret scanner already errors on embedded
// credentials in these same files.

var webSinkPatterns = []struct {
	id, re, msg, fix string
}{
	{"web-javascript-uri", `(?i)\b(?:href|src|action)\s*=\s*["']\s*javascript:`,
		"web file uses a javascript: URI in an HTML attribute",
		"Replace javascript: links with real routes or buttons with click handlers; javascript: URIs are an XSS smell reviewers flag."},
	{"web-eval-sink", `\beval\s*\(`,
		"web file calls eval()",
		"eval() executes arbitrary strings as code. Parse the data instead, or ship precompiled code; if unavoidable, document why in your release notes."},
	{"web-function-constructor", `\bnew\s+Function\s*\(`,
		"web file uses the Function constructor (eval-equivalent)",
		"The Function constructor compiles strings to code like eval(). Ship compiled code instead, or document why it is required."},
}

func checkWebBundle(baseDir string, files []string, web *citrsWebPayload) []Finding {
	var findings []Finding
	add := func(id, msg, fix string) {
		findings = append(findings, Finding{ID: id, Rule: "web-bundle", Severity: SevError, File: "citrs.json", Message: msg, Remediation: fix})
	}
	entry := filepath.ToSlash(strings.TrimSpace(web.Entry))
	if entry == "" {
		add("web-entry-empty", "manifest web bundle declares no entry point",
			"Set web.entry to the bundle entry point (e.g. \"web/index.html\") in citrs.json and repack.")
		return findings
	}
	entryOK := strings.HasPrefix(entry, "web/") && entry != "web/"
	for seg := range strings.SplitSeq(strings.TrimPrefix(entry, "web/"), "/") {
		if seg == ".." {
			entryOK = false
		}
	}
	if !entryOK {
		add("web-entry-path", fmt.Sprintf("web entry %q must live under web/ (no .. segments)", web.Entry),
			"Point web.entry at a file below web/ in the archive and repack.")
		return findings
	}
	if _, err := os.Stat(filepath.Join(baseDir, filepath.FromSlash(entry))); err != nil {
		add("web-entry-missing", fmt.Sprintf("web entry %s is declared but missing from the archive", entry),
			"Include the entry file in the web bundle (or fix web.entry) and repack.")
	}

	var webFiles []string
	var webBytes int64
	for _, f := range files {
		slash := filepath.ToSlash(f)
		if !strings.HasPrefix(slash, "web/") {
			continue
		}
		webFiles = append(webFiles, slash)
		if st, err := os.Stat(filepath.Join(baseDir, filepath.FromSlash(slash))); err == nil {
			webBytes += st.Size()
		}
	}
	if web.FileCount > 0 && web.FileCount != int64(len(webFiles)) {
		add("web-file-count", fmt.Sprintf("web bundle file count mismatch: manifest %d vs archive %d", web.FileCount, len(webFiles)),
			"Regenerate citrs.json from the actual web/ contents (entry, fileCount, bytes) and repack.")
	}
	if web.Bytes > 0 && web.Bytes != webBytes {
		add("web-bytes-mismatch", fmt.Sprintf("web bundle size mismatch: manifest %d vs archive %d", web.Bytes, webBytes),
			"Regenerate citrs.json from the actual web/ contents (entry, fileCount, bytes) and repack.")
	}

	compiled := make([]*regexp.Regexp, len(webSinkPatterns))
	for i, p := range webSinkPatterns {
		compiled[i] = regexp.MustCompile(p.re)
	}
	for _, rel := range webFiles {
		switch strings.ToLower(filepath.Ext(rel)) {
		case ".html", ".htm", ".js", ".mjs", ".cjs":
		default:
			continue
		}
		abs := filepath.Join(baseDir, filepath.FromSlash(rel))
		st, err := os.Stat(abs)
		if err != nil || st.Size() == 0 || st.Size() > 1<<20 || !isTextLikeFile(abs) {
			continue
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		for i, p := range webSinkPatterns {
			loc := compiled[i].FindIndex(data)
			if loc == nil {
				continue
			}
			evidence := string(data[loc[0]:loc[1]])
			if len(evidence) > 60 {
				evidence = evidence[:60]
			}
			findings = append(findings, Finding{
				ID: p.id, Rule: "web-bundle", Severity: SevWarning, File: rel,
				Line:    bytes.Count(data[:loc[0]], []byte("\n")) + 1,
				Message: p.msg, Evidence: strings.TrimSpace(evidence), Remediation: p.fix,
			})
		}
	}
	return findings
}

// --- bundle metadata (macOS .app / extracted trees) ---

// plistDict is a minimal Apple plist reader: top-level dict with
// string/bool/integer/array values. Enough for Info.plist identity
// keys and entitlement key lists.
func parsePlistDict(data []byte) map[string]any {
	dec := xml.NewDecoder(bytes.NewReader(data))
	out := map[string]any{}
	var stack []string // "dict" / "array"
	type ctx struct {
		kind string
		dict map[string]any
		arr  []any
		key  string
	}
	var ctxs []ctx
	pushDict := func() { ctxs = append(ctxs, ctx{kind: "dict", dict: map[string]any{}}) }
	pushArr := func() { ctxs = append(ctxs, ctx{kind: "array"}) }
	assign := func(v any) {
		if len(ctxs) == 0 {
			return
		}
		top := &ctxs[len(ctxs)-1]
		switch top.kind {
		case "dict":
			if top.key != "" {
				top.dict[top.key] = v
				top.key = ""
			}
		case "array":
			top.arr = append(top.arr, v)
		}
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "dict":
				pushDict()
			case "array":
				pushArr()
				stack = append(stack, "array")
			case "key":
				var s string
				_ = dec.DecodeElement(&s, &t)
				if len(ctxs) > 0 {
					ctxs[len(ctxs)-1].key = s
				}
			case "string":
				var s string
				_ = dec.DecodeElement(&s, &t)
				assign(s)
			case "true":
				assign(true)
				_ = dec.Skip()
			case "false":
				assign(false)
				_ = dec.Skip()
			case "integer", "real":
				var s string
				_ = dec.DecodeElement(&s, &t)
				assign(s)
			}
		case xml.EndElement:
			if t.Name.Local == "dict" || t.Name.Local == "array" {
				if len(ctxs) == 0 {
					continue
				}
				top := ctxs[len(ctxs)-1]
				ctxs = ctxs[:len(ctxs)-1]
				if top.kind == "dict" {
					if len(ctxs) == 0 {
						out = top.dict
					} else {
						assign(top.dict)
					}
				} else {
					assign(top.arr)
				}
			}
		}
	}
	_ = stack
	return out
}

func plistString(d map[string]any, key string) string {
	if v, ok := d[key].(string); ok {
		return v
	}
	return ""
}

func checkBundleMetadata(baseDir string, files []string, policy *Policy) []Finding {
	var findings []Finding
	banned := map[string]bool{}
	if policy != nil {
		for _, e := range policy.BannedEntitlements {
			banned[e] = true
		}
	}
	for _, rel := range files {
		name := filepath.Base(rel)
		lower := strings.ToLower(name)
		abs := filepath.Join(baseDir, filepath.FromSlash(rel))
		if name == "Info.plist" {
			data, err := os.ReadFile(abs)
			if err != nil {
				continue
			}
			if len(data) > 1<<20 {
				continue
			}
			d := parsePlistDict(data)
			if plistString(d, "CFBundleExecutable") == "" {
				findings = append(findings, Finding{
					ID: "plist-no-exec", Rule: "info-plist", Severity: SevWarning, File: rel,
					Message:     "Info.plist has no CFBundleExecutable",
					Remediation: "Set CFBundleExecutable to the main executable name. macOS may refuse to launch bundles without it.",
				})
			}
		}
		if strings.HasSuffix(lower, ".entitlements") || name == "embedded.entitlements" {
			data, err := os.ReadFile(abs)
			if err != nil {
				continue
			}
			d := parsePlistDict(data)
			for key := range d {
				if banned[key] {
					findings = append(findings, Finding{
						ID: "banned-entitlement", Rule: "entitlements", Severity: SevError, File: rel,
						Message:     fmt.Sprintf("entitlement %s is banned by store policy", key),
						Evidence:    key,
						Remediation: "Remove this entitlement unless your app truly needs it; if it does, request a policy exception from the store team before publishing.",
					})
				}
			}
			// get-task-allow via true value is covered by key presence above.
		}
		// Banned substrings in small text files (config/scripts).
		if policy != nil && len(policy.BannedStrings) > 0 {
			st, err := os.Stat(abs)
			if err == nil && st.Size() > 0 && st.Size() <= 1<<20 && isTextLikeFile(abs) {
				data, _ := os.ReadFile(abs)
				low := strings.ToLower(string(data))
				for _, bad := range policy.BannedStrings {
					if bad != "" && strings.Contains(low, strings.ToLower(bad)) {
						findings = append(findings, Finding{
							ID: "banned-string", Rule: "store-policy", Severity: SevError, File: rel,
							Message:     fmt.Sprintf("file contains banned string %q (store policy)", bad),
							Evidence:    bad,
							Remediation: "Remove the banned content from the shipped artifact. If this is a false positive, contact the store team.",
						})
					}
				}
			}
		}
	}
	return findings
}

func isTextLikeFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 4096)
	n, _ := f.Read(buf)
	return isTextLike(buf[:n])
}

// --- Debian maintainer scripts ---

var debScriptPatterns = []struct {
	id, re, sev, msg, fix string
}{
	{"deb-curl-pipe-shell", `(?im)\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b`, "error",
		"maintainer script pipes a remote download straight into a shell",
		"Download, checksum-verify, and pin the exact file; never execute unverified remote code at install time."},
	{"deb-chmod-777", `(?im)chmod\s+(?:777|a\+rwx|0777)\b`, "warning",
		"maintainer script makes files world-writable (chmod 777)",
		"Use least-privilege modes (0644/0755) scoped to the files your app owns."},
	{"deb-cleartext-download", `(?im)\b(?:curl|wget)\b[^|\n]*\bhttp://`, "error",
		"maintainer script downloads over cleartext HTTP",
		"Switch the download to HTTPS and verify its SHA-256 before use."},
	{"deb-sudoers-write", `(?im)/etc/sudoers`, "error",
		"maintainer script writes to /etc/sudoers",
		"A desktop app must not modify sudoers at install time. Remove this step; request elevation through documented OS prompts instead."},
}

func checkDebScripts(baseDir string, files []string) []Finding {
	var findings []Finding
	for _, rel := range files {
		base := filepath.Base(rel)
		switch base {
		case "postinst", "preinst", "postrm", "prerm", "config":
		default:
			continue
		}
		if !strings.HasPrefix(filepath.ToSlash(rel), "control/") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(baseDir, filepath.FromSlash(rel)))
		if err != nil {
			continue
		}
		text := string(data)
		for _, p := range debScriptPatterns {
			re := regexp.MustCompile(p.re)
			if loc := re.FindStringIndex(text); loc != nil {
				sev := SevError
				if p.sev == "warning" {
					sev = SevWarning
				}
				findings = append(findings, Finding{
					ID: "deb-script-" + p.id, Rule: "deb-maintainer-script", Severity: sev, File: rel,
					Message:     p.msg,
					Evidence:    strings.TrimSpace(text[loc[0]:loc[1]]),
					Remediation: p.fix,
				})
			}
		}
	}
	return findings
}

// --- code-signature presence (static, dependency-free) ---

func checkBinarySignature(path string, data []byte, format Format, policy *Policy) []Finding {
	switch format {
	case FormatMachO:
		if !machOCodesigned(data) {
			return []Finding{{
				ID: "unsigned-macho", Rule: "code-signature", Severity: unsignedSeverity(policy, policy != nil && policy.RequireSignatureMacOS),
				Message:     "Mach-O binary has no LC_CODE_SIGNATURE (unsigned)",
				Remediation: "Code-sign the app (codesign --force --sign \"Developer ID\" MyApp.app) so Gatekeeper accepts it. Store policy may require signatures.",
			}}
		}
	case FormatPE, FormatExe:
		if !peHasAuthenticode(data) {
			return []Finding{{
				ID: "unsigned-pe", Rule: "code-signature", Severity: unsignedSeverity(policy, policy != nil && policy.RequireSignatureWindows),
				Message:     "PE binary has no Authenticode certificate table (unsigned)",
				Remediation: "Sign the installer with signtool (Azure Trusted Signing or a code-signing certificate). Unsigned executables trigger SmartScreen warnings for users.",
			}}
		}
	case FormatELF, FormatAppImage:
		return []Finding{{
			ID: "elf-signing-note", Rule: "code-signature", Severity: SevInfo,
			Message:     "Linux ELF/AppImage binaries have no platform signature to verify locally",
			Remediation: "Optionally sign with GPG/minisign and ship the detached signature alongside the artifact; the store records the SHA-256 either way.",
		}}
	}
	return nil
}

// machOCodesigned reports whether any Mach-O (thin or fat) slice carries
// an LC_CODE_SIGNATURE load command.
func machOCodesigned(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	magic := binary.BigEndian.Uint32(data[:4])
	switch magic {
	case 0xcafebabe: // fat
		if len(data) < 8 {
			return false
		}
		n := int(binary.BigEndian.Uint32(data[4:8]))
		off := 8
		for i := 0; i < n && off+20 <= len(data); i++ {
			// fat_arch: cputype, cpusubtype, offset, size, align (5x u32)
			offset := int(binary.BigEndian.Uint32(data[off+8 : off+12]))
			size := int(binary.BigEndian.Uint32(data[off+12 : off+16]))
			if offset >= 0 && size > 0 && offset+size <= len(data) {
				if machOCodesigned(data[offset : offset+size]) {
					return true
				}
			}
			off += 20
		}
		return false
	case 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe:
		is64 := magic == 0xfeedfacf || magic == 0xcffaedfe
		le := magic == 0xcefaedfe || magic == 0xcffaedfe
		headerSize := 28
		if is64 {
			headerSize = 32
		}
		if len(data) < headerSize {
			return false
		}
		var order binary.ByteOrder = binary.BigEndian
		if le {
			order = binary.LittleEndian
		}
		ncmds := int(order.Uint32(data[16:20]))
		off := headerSize
		for i := 0; i < ncmds; i++ {
			if off+8 > len(data) {
				return false
			}
			cmd := order.Uint32(data[off : off+4])
			cmdsize := int(order.Uint32(data[off+4 : off+8]))
			if cmd == 0x1d { // LC_CODE_SIGNATURE
				return true
			}
			if cmdsize <= 0 {
				return false
			}
			off += cmdsize
		}
		return false
	}
	return false
}

// peHasAuthenticode reports whether the PE optional header's
// certificate-table data directory (index 4) is present.
func peHasAuthenticode(data []byte) bool {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return false
	}
	elfanew := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if elfanew < 0 || elfanew+24 > len(data) {
		return false
	}
	if string(data[elfanew:elfanew+4]) != "PE\x00\x00" {
		return false
	}
	coff := elfanew + 4
	sizeOpt := int(binary.LittleEndian.Uint16(data[coff+16 : coff+18]))
	opt := coff + 20
	if opt+2 > len(data) {
		return false
	}
	magic := binary.LittleEndian.Uint16(data[opt : opt+2])
	// Data directories start after the standard+windows fields:
	// PE32: 96 bytes in, PE32+: 112 bytes in.
	dirOffset := opt + 96
	if magic == 0x20b {
		dirOffset = opt + 112
	} else if magic != 0x10b {
		return false
	}
	certEntry := dirOffset + 4*8
	if certEntry+8 > len(data) || certEntry+8 > opt+sizeOpt {
		return false
	}
	va := binary.LittleEndian.Uint32(data[certEntry : certEntry+4])
	size := binary.LittleEndian.Uint32(data[certEntry+4 : certEntry+8])
	return va != 0 && size != 0
}
