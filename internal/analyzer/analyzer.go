package analyzer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Severity levels for findings. Errors always fail a scan; warnings
// fail only under --strict (store policy may also promote them).
type Severity string

const (
	SevError   Severity = "error"
	SevWarning Severity = "warning"
	SevInfo    Severity = "info"
)

// Finding is one actionable scan result. Message + Remediation are
// printed verbatim in the terminal so developers never have to guess
// what to fix.
type Finding struct {
	ID          string   `json:"id"`
	Rule        string   `json:"rule"`
	Severity    Severity `json:"severity"`
	File        string   `json:"file,omitempty"`
	Line        int      `json:"line,omitempty"`
	Message     string   `json:"message"`
	Evidence    string   `json:"evidence,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
}

// ArtifactInfo identifies the scanned build artifact.
type ArtifactInfo struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Format string `json:"format"`
}

// ScanOptions controls one Scan run.
type ScanOptions struct {
	ArtifactPath string
	Format       string // override; "" = auto-detect
	Policy       *Policy
	Yara         *Engine // may be nil (YARA checks skipped with a warning)
	Limits       Limits
	// Publish elevates container-opaque findings to errors: publish
	// requires inspectable .citrs packages, while standalone scan
	// keeps them informational.
	Publish bool
	// MaxFileScanBytes is the in-memory threshold: files up to this
	// size are scanned whole; larger files use the streaming window
	// scanner (constant memory, full coverage for patterns up to
	// StreamOverlapBytes). 0 = 256 MiB.
	MaxFileScanBytes int64
	// StreamWindowBytes / StreamOverlapBytes configure the sliding
	// window for files above MaxFileScanBytes. 0 = 4 MiB / 64 KiB.
	StreamWindowBytes  int64
	StreamOverlapBytes int64
}

func defaultScanCap() int64 { return 256 << 20 }

// HashFile returns lowercase hex SHA-256 and size of path.
func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// Format is the detected artifact format.
type Format string

const (
	FormatCitrs    Format = "citrs"
	FormatZip      Format = "zip"
	FormatTarGz    Format = "tar.gz"
	FormatDMG      Format = "dmg"
	FormatPkg      Format = "pkg"
	FormatExe      Format = "exe"
	FormatMSI      Format = "msi"
	FormatDeb      Format = "deb"
	FormatRPM      Format = "rpm"
	FormatAppImage Format = "appimage"
	FormatApp      Format = "app"
	FormatELF      Format = "elf"
	FormatMachO    Format = "macho"
	FormatPE       Format = "pe"
	FormatUnknown  Format = "unknown"
)

// DetectFormat sniffs magic bytes + extension. header is the first
// bytes of the file (may be short); isDir covers .app bundles.
func DetectFormat(path string, header []byte, isDir bool) Format {
	ext := strings.ToLower(filepath.Ext(path))
	if isDir {
		if ext == ".app" {
			return FormatApp
		}
		return FormatUnknown
	}
	if len(header) >= 4 {
		switch {
		case header[0] == 'P' && header[1] == 'K' && (header[2] == 3 && header[3] == 4 || header[2] == 5 && header[3] == 6):
			return FormatZip // refined to citrs by caller when citrs.json present
		case header[0] == 0x1f && header[1] == 0x8b:
			return FormatTarGz
		case header[0] == 0x7f && header[1] == 'E' && header[2] == 'L' && header[3] == 'F':
			if ext == ".appimage" {
				return FormatAppImage
			}
			return FormatELF
		case header[0] == 'M' && header[1] == 'Z':
			return FormatPE
		case header[0] == 0xfe && header[1] == 0xed && header[2] == 0xfa && (header[3] == 0xce || header[3] == 0xcf):
			return FormatMachO
		case header[0] == 0xce && header[1] == 0xfa && header[2] == 0xed && header[3] == 0xfe:
			return FormatMachO
		case header[0] == 0xcf && header[1] == 0xfa && header[2] == 0xed && header[3] == 0xfe:
			return FormatMachO
		case header[0] == 0xca && header[1] == 0xfe && header[2] == 0xba && header[3] == 0xbe:
			return FormatMachO // fat binary
		case header[0] == 'x' && header[1] == 'a' && header[2] == 'r' && header[3] == '!':
			return FormatPkg
		case header[0] == 0xed && header[1] == 0xab && header[2] == 0xee && header[3] == 0xdb:
			return FormatRPM
		case header[0] == 0xd0 && header[1] == 0xcf && header[2] == 0x11 && header[3] == 0xe0:
			return FormatMSI
		case header[0] == '!' && header[1] == '<':
			return FormatDeb
		}
	}
	switch ext {
	case ".dmg":
		return FormatDMG
	case ".pkg", ".mpkg":
		return FormatPkg
	case ".msi", ".msix":
		return FormatMSI
	case ".exe":
		return FormatExe
	case ".deb":
		return FormatDeb
	case ".rpm":
		return FormatRPM
	case ".appimage":
		return FormatAppImage
	case ".citrs":
		return FormatCitrs
	case ".zip":
		return FormatZip
	case ".tgz", ".tar.gz":
		return FormatTarGz
	case ".app":
		return FormatUnknown // directory handled above; file .app is unusual
	}
	return FormatUnknown
}

func readHeader(path string, n int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, n)
	m, err := io.ReadFull(f, buf)
	if err == io.ErrUnexpectedEOF || err == io.EOF {
		return buf[:m], nil
	}
	return buf[:m], err
}

// Scan runs all local checks against the artifact and returns its
// identity plus findings. Extracted archives live in a private temp
// dir that is wiped (best-effort overwrite + RemoveAll) before Scan
// returns, including on error paths.
func Scan(opts ScanOptions) (*ArtifactInfo, []Finding, int, error) {
	info := &ArtifactInfo{}
	st, err := os.Stat(opts.ArtifactPath)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("stat artifact: %w", err)
	}
	info.Name = filepath.Base(opts.ArtifactPath)
	info.Size = st.Size()

	limits := opts.Limits
	if limits.MaxFiles == 0 {
		limits = DefaultLimits()
	}
	policy := opts.Policy
	if policy == nil {
		policy = DefaultPolicy()
	}
	scanCap := opts.MaxFileScanBytes
	if scanCap == 0 {
		scanCap = defaultScanCap()
	}
	windowBytes := opts.StreamWindowBytes
	if windowBytes == 0 {
		windowBytes = 4 << 20
	}
	overlapBytes := opts.StreamOverlapBytes
	if overlapBytes == 0 {
		overlapBytes = 64 << 10
	}

	var findings []Finding
	filesScanned := 0

	if st.IsDir() {
		// .app bundle (or any directory): walk it directly, no extraction.
		info.SHA256 = "" // directories have no single digest; hash set by caller packing step
		format := Format(opts.Format)
		if format == "" {
			format = DetectFormat(opts.ArtifactPath, nil, true)
		}
		info.Format = string(format)
		files, err := listFiles(opts.ArtifactPath)
		if err != nil {
			return info, nil, 0, err
		}
		findings = append(findings, scanFileSet(opts.ArtifactPath, files, policy, opts.Yara, scanCap, windowBytes, overlapBytes, &filesScanned)...)
		findings = append(findings, checkBundleMetadata(opts.ArtifactPath, files, policy)...)
		return info, findings, filesScanned, nil
	}

	sha, _, err := HashFile(opts.ArtifactPath)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("hash artifact: %w", err)
	}
	info.SHA256 = sha

	header, err := readHeader(opts.ArtifactPath, 512)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("read artifact header: %w", err)
	}
	format := Format(opts.Format)
	if format == "" {
		format = DetectFormat(opts.ArtifactPath, header, false)
	}
	info.Format = string(format)

	extractRoot, err := os.MkdirTemp("", "publisher-scan-*")
	if err != nil {
		return nil, nil, 0, fmt.Errorf("create temp dir: %w", err)
	}
	defer WipeDir(extractRoot)

	var extracted []string
	var baseDir string
	hasExtracted := false
	switch format {
	case FormatZip, FormatCitrs:
		artFile, err := os.Open(opts.ArtifactPath)
		if err != nil {
			return info, findings, 0, err
		}
		// ZIP artifacts default to the citrs pool limits (20 GiB); a
		// caller-supplied Limits override always wins.
		extractLimits := limits
		if opts.Limits.MaxTotalBytes == 0 {
			extractLimits = CitrsLimits()
		}
		files, err := ExtractZip(artFile, st.Size(), extractRoot, extractLimits)
		artFile.Close()
		if err != nil {
			return info, findings, 0, fmt.Errorf("extract artifact: %w", err)
		}
		extracted = files
		baseDir = extractRoot
		hasExtracted = true
		// A zip with a root citrs.json is a citrs package.
		if format == FormatZip {
			for _, f := range files {
				if f == "citrs.json" {
					format = FormatCitrs
					info.Format = string(format)
					break
				}
			}
		}
	case FormatTarGz:
		f, err := os.Open(opts.ArtifactPath)
		if err != nil {
			return nil, nil, 0, err
		}
		files, err := ExtractTarGz(f, extractRoot, limits)
		f.Close()
		if err != nil {
			return info, findings, 0, fmt.Errorf("extract artifact: %w", err)
		}
		extracted, baseDir = files, extractRoot
		hasExtracted = true
	case FormatDeb:
		artFile, err := os.Open(opts.ArtifactPath)
		if err != nil {
			return info, findings, 0, err
		}
		files, err := ExtractDeb(artFile, st.Size(), extractRoot, limits)
		artFile.Close()
		if err != nil {
			return info, findings, 0, fmt.Errorf("extract artifact: %w", err)
		}
		extracted, baseDir = files, extractRoot
		hasExtracted = true
	default:
		// Opaque/container formats (dmg, pkg/xar, msi/OLE, rpm, bare
		// binaries): scan the raw bytes. No extraction is attempted
		// (no free pure-Go readers exist for dmg/pkg/msi/rpm in the
		// stdlib); YARA + secret/entropy scanners still run over the
		// full byte stream subject to the per-file cap.
	}

	if format == FormatDMG || format == FormatPkg || format == FormatMSI || format == FormatRPM {
		opaqueSev := SevInfo
		if opts.Publish {
			opaqueSev = SevError
		}
		findings = append(findings, Finding{
			ID: "container-opaque", Rule: "container-opaque", Severity: opaqueSev,
			Message:     fmt.Sprintf("%s containers cannot be unpacked without platform tools; scanned as raw bytes (hash, YARA, secret/entropy). Inner payloads are not individually inspected.", strings.ToUpper(string(format))),
			Remediation: "For deeper inspection, publish the inner .app/.exe/.deb payload (or wrap it in a .citrs package) and re-run scan on that.",
		})
	}

	if hasExtracted && baseDir != "" {
		findings = append(findings, scanFileSet(baseDir, extracted, policy, opts.Yara, scanCap, windowBytes, overlapBytes, &filesScanned)...)
		if format == FormatCitrs {
			findings = append(findings, checkCitrsPackage(baseDir, extracted, info)...)
		}
		if format == FormatDeb {
			findings = append(findings, checkDebScripts(baseDir, extracted)...)
		}
		findings = append(findings, checkBundleMetadata(baseDir, extracted, policy)...)
	} else {
		// Raw single-file scan (streaming above the threshold).
		fileFindings, err := scanOneFile(opts.ArtifactPath, info.Name, policy, opts.Yara, scanCap, windowBytes, overlapBytes)
		if err != nil {
			return info, findings, 0, err
		}
		filesScanned++
		findings = append(findings, fileFindings...)
		sigData, err := readCapped(opts.ArtifactPath, 4<<20)
		if err != nil {
			return info, findings, 0, err
		}
		findings = append(findings, checkBinarySignature(opts.ArtifactPath, sigData, format, policy)...)
	}

	return info, findings, filesScanned, nil
}

func listFiles(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	return out, err
}

func readCapped(path string, cap int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, cap))
}

func scanFileSet(baseDir string, rels []string, policy *Policy, yara *Engine, threshold, windowBytes, overlapBytes int64, filesScanned *int) []Finding {
	var findings []Finding
	for _, rel := range rels {
		abs := filepath.Join(baseDir, filepath.FromSlash(rel))
		st, err := os.Stat(abs)
		if err != nil {
			continue
		}
		if st.IsDir() {
			continue
		}
		*filesScanned++
		fileFindings, err := scanOneFile(abs, rel, policy, yara, threshold, windowBytes, overlapBytes)
		if err != nil {
			findings = append(findings, Finding{
				ID: "read-error", Rule: "read-error", Severity: SevWarning, File: rel,
				Message:     fmt.Sprintf("could not read %s: %v", rel, err),
				Remediation: "Ensure the artifact is readable and not locked by another process, then re-run.",
			})
			continue
		}
		findings = append(findings, fileFindings...)
	}
	return findings
}

// scanOneFile scans a single file. Files up to threshold are read whole
// (exact legacy behavior); larger files use the streaming window scanner
// below (constant memory, full coverage).
func scanOneFile(path, label string, policy *Policy, yara *Engine, threshold, windowBytes, overlapBytes int64) ([]Finding, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() <= threshold {
		data, err := readCapped(path, st.Size())
		if err != nil {
			return nil, err
		}
		return scanBytesAt(label, data, policy, yara, 0, 0), nil
	}
	return scanFileStreaming(path, label, policy, yara, windowBytes, overlapBytes)
}

// scanFileStreaming scans a large file through overlapping windows.
// Windows advance by (window-overlap); findings are reported with
// absolute offsets/lines and de-duplicated (the same match found in
// two overlapping windows is emitted once). Patterns longer than the
// overlap may be missed at a window boundary — overlap (64 KiB by
// default) dwarfs every bundled rule string and credential token.
func scanFileStreaming(path, label string, policy *Policy, yara *Engine, windowBytes, overlapBytes int64) ([]Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	if overlapBytes >= windowBytes {
		overlapBytes = windowBytes / 4
	}
	step := windowBytes - overlapBytes
	if step <= 0 {
		step = windowBytes
	}
	buf := make([]byte, windowBytes)
	var findings []Finding
	seen := map[string]bool{}
	lineBase := 0
	for start := int64(0); start < size; start += step {
		end := start + windowBytes
		if end > size {
			end = size
		}
		n, readErr := f.ReadAt(buf[:end-start], start)
		if readErr != nil && readErr != io.EOF {
			return nil, readErr
		}
		windowFindings := scanBytesAt(label, buf[:n], policy, yara, start, lineBase)
		for _, fd := range windowFindings {
			key := fd.ID + "|" + fmt.Sprint(fd.Line) + "|" + fd.Evidence
			if !seen[key] {
				seen[key] = true
				findings = append(findings, fd)
			}
		}
		advance := step
		if advance > int64(n) {
			advance = int64(n)
		}
		lineBase += bytes.Count(buf[:advance], []byte("\n"))
		if end >= size {
			break
		}
	}
	return findings, nil
}

func scanBytes(fileLabel string, data []byte, policy *Policy, yara *Engine) []Finding {
	return scanBytesAt(fileLabel, data, policy, yara, 0, 0)
}

// scanBytesAt scans one in-memory window. baseOffset shifts YARA match
// offsets to absolute file offsets; baseLine shifts secret line numbers.
func scanBytesAt(fileLabel string, data []byte, policy *Policy, yara *Engine, baseOffset int64, baseLine int) []Finding {
	var findings []Finding
	if yara != nil {
		matches, err := yara.ScanBytes(fileLabel, data)
		if err != nil {
			findings = append(findings, Finding{
				ID: "yara-engine-error", Rule: "yara-engine-error", Severity: SevError, File: fileLabel,
				Message:     fmt.Sprintf("YARA scan failed: %v", err),
				Remediation: "Update publishr (publishr update) or re-run with --offline to use bundled rules, then scan again.",
			})
		} else {
			for _, m := range matches {
				for i := range m.Offsets {
					m.Offsets[i] += baseOffset
				}
				sev := SevError
				switch m.Meta["severity"] {
				case "warning", "warn":
					sev = SevWarning
				case "info":
					sev = SevInfo
				}
				desc := m.Meta["description"]
				if desc == "" {
					desc = "matched rule " + m.Rule
				}
				rem := m.Meta["remediation"]
				if rem == "" {
					rem = fmt.Sprintf("Remove the matched content (rule %s). If this is a false positive, contact the store team with the rule name and file.", m.Rule)
				}
				findings = append(findings, Finding{
					ID: "yara-" + m.Rule, Rule: m.Rule, Severity: sev, File: fileLabel,
					Message:     desc,
					Evidence:    fmt.Sprintf("strings %v at offsets %v", m.Strings, m.Offsets),
					Remediation: rem,
				})
			}
		}
	}
	allowed := map[string]bool{}
	if policy != nil {
		for _, h := range policy.AllowedCleartextHosts {
			allowed[strings.ToLower(h)] = true
		}
	}
	secretFindings := ScanSecrets(fileLabel, data, allowed)
	for i := range secretFindings {
		if secretFindings[i].Line > 0 {
			secretFindings[i].Line += baseLine
		}
	}
	findings = append(findings, secretFindings...)
	return findings
}
