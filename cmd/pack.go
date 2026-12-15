package cmd

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/citrs-app/publishr/internal/analyzer"
	"github.com/spf13/cobra"
)

// pack builds a deterministic .citrs package: STORE-only zip (the
// format citrsPackage.ts installs), fixed 1980 timestamps, sorted
// entries (citrs.json first), per-platform payloads re-hashed from
// the actual bytes so manifest size/sha256 always match.

type packPayloadSpec struct {
	Platform string
	Path     string
}

type packOptions struct {
	Name     string
	Slug     string
	Version  string // optional app version, stored as appVersion
	Out      string
	Payloads []packPayloadSpec
	// WebDir, when set, is packed as the static web bundle under web/
	// (entry web/index.html). May combine with platform payloads or
	// stand alone as a web-only package.
	WebDir string
}

type packPayloadEntry struct {
	File   string `json:"file"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type packManifest struct {
	Format     string                       `json:"format"`
	Version    int                          `json:"version"`
	Kind       string                       `json:"kind"`
	App        packApp                      `json:"app"`
	AppVersion string                       `json:"appVersion,omitempty"`
	Platforms  map[string]*packPayloadEntry `json:"platforms"`
	Web        *packWebPayload              `json:"web,omitempty"`
}

// packWebPayload mirrors citrs lab's app pipeline (appPackage.ts):
// entry + fileCount + total bytes over the web/ entries.
type packWebPayload struct {
	Entry     string `json:"entry"`
	FileCount int64  `json:"fileCount"`
	Bytes     int64  `json:"bytes"`
}

type packApp struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
}

var packSlugRe = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

func slugifyPack(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	lastDash := true // trim leading separators
	for _, r := range lower {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "app"
	}
	return s
}

func packPlatformForExt(ext string) (string, bool) {
	ext = strings.ToLower(ext)
	for _, platform := range []string{"macos", "windows", "linux"} {
		exts, _ := analyzer.PayloadExtensionsFor(platform)
		for _, e := range exts {
			if e == ext {
				return platform, true
			}
		}
	}
	return "", false
}

type packResolved struct {
	platform string
	entry    string
	src      string
	size     int64
	sha      string
	crc      uint32
}

// packCitrus is the testable core of the pack command.
func packCitrus(opts packOptions) (string, error) {
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		return "", fmt.Errorf("--name is required (your app's display name)")
	}
	slug := strings.TrimSpace(opts.Slug)
	if slug == "" {
		slug = slugifyPack(name)
	}
	if !packSlugRe.MatchString(slug) {
		return "", fmt.Errorf("invalid slug %q (lowercase letters, numbers, hyphens)", slug)
	}
	if len(opts.Payloads) == 0 && strings.TrimSpace(opts.WebDir) == "" {
		return "", fmt.Errorf("at least one payload is required (positional file, --platform <os>=<path>, or --web <dir>)")
	}

	var resolvedList []packResolved
	seen := map[string]bool{}
	var cleanups []string
	defer func() {
		for _, p := range cleanups {
			os.Remove(p)
		}
	}()

	for _, spec := range opts.Payloads {
		platform := strings.ToLower(strings.TrimSpace(spec.Platform))
		src := spec.Path
		st, err := os.Stat(src)
		if err != nil {
			return "", fmt.Errorf("stat payload %s: %w", src, err)
		}
		if seen[platform] {
			return "", fmt.Errorf("duplicate payload for platform %q", platform)
		}
		seen[platform] = true

		if st.IsDir() {
			// .app bundles become .dmg payloads via hdiutil (macOS).
			if platform != "macos" || !strings.HasSuffix(strings.ToLower(src), ".app") {
				return "", fmt.Errorf("directory payloads must be macOS .app bundles (got %s for %s)", src, platform)
			}
			dmg, err := appBundleToDMG(src)
			if err != nil {
				return "", err
			}
			cleanups = append(cleanups, dmg)
			src = dmg
			st, err = os.Stat(src)
			if err != nil {
				return "", err
			}
		}

		allowed, known := analyzer.PayloadExtensionsFor(platform)
		if !known {
			return "", fmt.Errorf("unknown platform %q (macos, windows, linux)", platform)
		}
		base := filepath.Base(src)
		ext := strings.ToLower(filepath.Ext(base))
		extOK := false
		for _, e := range allowed {
			if e == ext {
				extOK = true
				break
			}
		}
		if !extOK {
			return "", fmt.Errorf("payload %s has unsupported extension %q for %s (allowed: %s)", base, ext, platform, strings.Join(allowed, ", "))
		}
		if st.Size() > 0xFFFFFFFF {
			return "", fmt.Errorf("payload %s is too large for a STORE zip entry (>4 GiB)", base)
		}
		sha, size, crc, err := hashFileCRC(src)
		if err != nil {
			return "", fmt.Errorf("hash payload %s: %w", base, err)
		}
		resolvedList = append(resolvedList, packResolved{
			platform: platform,
			entry:    "payload/" + platform + "/" + base,
			src:      src,
			size:     size,
			sha:      sha,
			crc:      crc,
		})
	}

	platforms := map[string]*packPayloadEntry{}
	var totalBytes int64
	for _, r := range resolvedList {
		platforms[r.platform] = &packPayloadEntry{
			File:   r.entry,
			Name:   filepath.Base(r.src),
			Size:   r.size,
			SHA256: r.sha,
		}
		totalBytes += r.size
	}

	var webFiles []packResolved
	var web *packWebPayload
	if strings.TrimSpace(opts.WebDir) != "" {
		wf, wp, err := resolveWebDir(opts.WebDir)
		if err != nil {
			return "", err
		}
		webFiles, web = wf, wp
		totalBytes += wp.Bytes
	}
	// Per-platform cap: each payload and the web bundle total must be
	// ≤800 MiB (enforced again at publish with HTTP 413); fail at pack
	// time instead of after a scan+attest cycle. The total ceiling
	// (4 platforms x 800 MiB) is a backstop only.
	for _, r := range resolvedList {
		if err := checkPlatformSize(fmt.Sprintf("payload %s (%s)", filepath.Base(r.src), r.platform), r.size); err != nil {
			return "", err
		}
	}
	if web != nil {
		if err := checkPlatformSize("web bundle", web.Bytes); err != nil {
			return "", err
		}
	}
	if totalBytes > publishMaxBytes {
		return "", fmt.Errorf("payloads total %d bytes (%.0f MiB); package limit is %d MiB (4 platforms x 800 MiB) — trim payloads (`publishr scan` still works for pre-flight)", totalBytes, float64(totalBytes)/(1<<20), publishMaxBytes>>20)
	}

	manifestBytes, err := json.MarshalIndent(packManifest{
		Format:     "citrs",
		Version:    1,
		Kind:       "package",
		App:        packApp{Name: name, Slug: slug},
		AppVersion: strings.TrimSpace(opts.Version),
		Platforms:  platforms,
		Web:        web,
	}, "", "  ")
	if err != nil {
		return "", err
	}
	manifestBytes = append(manifestBytes, '\n')

	out := opts.Out
	if out == "" {
		out = slug + ".citrs"
	}
	if err := writeDeterministicCitrus(out, manifestBytes, resolvedList, webFiles); err != nil {
		os.Remove(out)
		return "", err
	}
	return out, nil
}

func hashFileCRC(path string) (string, int64, uint32, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, 0, err
	}
	defer f.Close()
	h := sha256.New()
	crc := crc32.NewIEEE()
	n, err := io.Copy(io.MultiWriter(h, crc), f)
	if err != nil {
		return "", 0, 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, crc.Sum32(), nil
}

// resolveWebDir collects a static web directory as web/ entries in
// deterministic (sorted) order. Symlinks are rejected rather than
// followed: a bundle must describe the exact bytes it ships.
func resolveWebDir(root string) ([]packResolved, *packWebPayload, error) {
	st, err := os.Stat(root)
	if err != nil {
		return nil, nil, fmt.Errorf("stat web directory %s: %w", root, err)
	}
	if !st.IsDir() {
		return nil, nil, fmt.Errorf("web bundle %s is not a directory (pass the folder containing index.html)", root)
	}
	var rels []string
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("web bundle entry %s is a symlink; pack real files instead", filepath.ToSlash(p))
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rels = append(rels, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	sort.Strings(rels)
	hasIndex := false
	for _, rel := range rels {
		if rel == "index.html" {
			hasIndex = true
			break
		}
	}
	if !hasIndex {
		return nil, nil, fmt.Errorf("web directory %s must contain index.html at its root (the bundle entry point)", root)
	}
	resolved := make([]packResolved, 0, len(rels))
	var total int64
	for _, rel := range rels {
		src := filepath.Join(root, filepath.FromSlash(rel))
		info, err := os.Stat(src)
		if err != nil {
			return nil, nil, fmt.Errorf("stat web file %s: %w", rel, err)
		}
		if info.Size() > 0xFFFFFFFF {
			return nil, nil, fmt.Errorf("web file %s is too large for a STORE zip entry (>4 GiB)", rel)
		}
		sha, size, crc, err := hashFileCRC(src)
		if err != nil {
			return nil, nil, fmt.Errorf("hash web file %s: %w", rel, err)
		}
		resolved = append(resolved, packResolved{
			platform: "web",
			entry:    "web/" + rel,
			src:      src,
			size:     size,
			sha:      sha,
			crc:      crc,
		})
		total += size
	}
	return resolved, &packWebPayload{
		Entry:     "web/index.html",
		FileCount: int64(len(resolved)),
		Bytes:     total,
	}, nil
}

func writeDeterministicCitrus(out string, manifest []byte, payloads []packResolved, webFiles []packResolved) error {
	// Sort all payload entries together for byte-determinism.
	all := make([]packResolved, 0, len(payloads)+len(webFiles))
	all = append(all, payloads...)
	all = append(all, webFiles...)
	payloads = all
	sort.Slice(payloads, func(i, j int) bool { return payloads[i].entry < payloads[j].entry })
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(f)
	fixed := time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	writeEntry := func(name string, size int64, crc uint32, fill func(w io.Writer) error) error {
		hdr := &zip.FileHeader{
			Name:               name,
			Method:             zip.Store,
			Modified:           fixed,
			CRC32:              crc,
			CompressedSize64:   uint64(size),
			UncompressedSize64: uint64(size),
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		return fill(w)
	}
	if err := writeEntry("citrs.json", int64(len(manifest)), crc32.ChecksumIEEE(manifest), func(w io.Writer) error {
		_, err := w.Write(manifest)
		return err
	}); err != nil {
		zw.Close()
		f.Close()
		return err
	}
	for _, p := range payloads {
		p := p
		err := writeEntry(p.entry, p.size, p.crc, func(w io.Writer) error {
			src, err := os.Open(p.src)
			if err != nil {
				return err
			}
			defer src.Close()
			_, err = io.Copy(w, src)
			return err
		})
		if err != nil {
			zw.Close()
			f.Close()
			return err
		}
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func appBundleToDMG(appDir string) (string, error) {
	hdiutil, err := exec.LookPath("hdiutil")
	if err != nil {
		return "", fmt.Errorf("packaging a .app directory requires hdiutil (macOS): create a .dmg manually (hdiutil create -srcfolder %s <name>.dmg) and pack that file", appDir)
	}
	tmp, err := os.CreateTemp("", "publisher-pack-*.dmg")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	tmp.Close()
	os.Remove(tmpPath)
	vol := strings.TrimSuffix(filepath.Base(appDir), ".app")
	cmd := exec.Command(hdiutil, "create", "-volname", vol, "-srcfolder", appDir, "-ov", "-format", "UDZO", tmpPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		os.Remove(tmpPath)
		return "", fmt.Errorf("hdiutil create failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return tmpPath, nil
}

var (
	packName     string
	packSlug     string
	packVersion  string
	packOut      string
	packPlatform []string
	packWebDir   string
)

var packCmd = &cobra.Command{
	Use:   "pack <payload>...",
	Short: "Package payload file(s) into a deterministic .citrs archive",
	Long: `Packs one payload per platform into a STORE-only .citrs zip with a
citrs.json manifest (per-payload size + SHA-256 computed from the actual
bytes). Byte-deterministic for identical inputs.

Platform is inferred from the payload extension (.dmg/.pkg -> macos,
.exe/.msi -> windows, .AppImage/.deb/.rpm/.sh -> linux), or set
explicitly with --platform <os>=<path> (repeatable). A macOS .app
directory is converted to .dmg via hdiutil when available.

A static web bundle is packed with --web <dir> (a directory containing
index.html at its root; files land under web/ with entry/fileCount/bytes
in citrs.json). It may stand alone (web-only package, no platform
payloads) or combine with platform payloads. A positional directory
containing index.html is treated as the web bundle.`,
	Args: cobra.ArbitraryArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		var payloads []packPayloadSpec
		webDir := packWebDir
		for _, entry := range packPlatform {
			i := strings.Index(entry, "=")
			if i < 1 {
				return fmt.Errorf("--platform must be <os>=<path> (got %q)", entry)
			}
			payloads = append(payloads, packPayloadSpec{Platform: entry[:i], Path: entry[i+1:]})
		}
		for _, arg := range args {
			st, err := os.Stat(arg)
			if err != nil {
				return fmt.Errorf("stat payload %s: %w", arg, err)
			}
			if st.IsDir() {
				if strings.HasSuffix(strings.ToLower(arg), ".app") {
					payloads = append(payloads, packPayloadSpec{Platform: "macos", Path: arg})
					continue
				}
				if _, err := os.Stat(filepath.Join(arg, "index.html")); err == nil {
					if webDir != "" {
						return fmt.Errorf("multiple web directories (%s and %s); pass exactly one --web bundle", webDir, arg)
					}
					webDir = arg
					continue
				}
				return fmt.Errorf("unsupported directory payload %s (macOS .app bundles, or a web directory containing index.html; pass a payload file otherwise)", arg)
			}
			platform, ok := packPlatformForExt(filepath.Ext(arg))
			if !ok {
				return fmt.Errorf("cannot infer platform for %s; use --platform <macos|windows|linux>=%s", arg, arg)
			}
			payloads = append(payloads, packPayloadSpec{Platform: platform, Path: arg})
		}

		out, err := packCitrus(packOptions{
			Name:     packName,
			Slug:     packSlug,
			Version:  packVersion,
			Out:      packOut,
			Payloads: payloads,
			WebDir:   webDir,
		})
		if err != nil {
			return err
		}

		if flags.JSON {
			sha, size, _, herr := hashFileCRC(out)
			if herr != nil {
				return herr
			}
			data, _ := json.Marshal(map[string]any{"out": out, "sha256": sha, "size": size, "slug": slugifyPack(packName)})
			fmt.Fprintln(cmd.OutOrStdout(), string(data))
			return nil
		}
		fmt.Fprintln(cmd.OutOrStdout(), renderOK("✓ Packed %s", out))
		fmt.Fprintf(cmd.OutOrStdout(), "  Next: publishr scan %s && publishr publish %s\n", out, out)
		return nil
	},
}

func init() {
	packCmd.Flags().StringVar(&packName, "name", "", "app display name (required)")
	packCmd.Flags().StringVar(&packSlug, "slug", "", "app slug (default: derived from --name)")
	packCmd.Flags().StringVar(&packVersion, "version", "", "app version label (stored as appVersion; manifest format version stays 1)")
	packCmd.Flags().StringVarP(&packOut, "out", "o", "", "output .citrs path (default: <slug>.citrs)")
	packCmd.Flags().StringArrayVar(&packPlatform, "platform", nil, "payload for a platform: <macos|windows|linux>=<path> (repeatable)")
	packCmd.Flags().StringVar(&packWebDir, "web", "", "static web bundle directory (contains index.html at its root; packed under web/)")
}
