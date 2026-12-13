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

	"github.com/citrs-app/publisher-cli/internal/analyzer"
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
	if len(opts.Payloads) == 0 {
		return "", fmt.Errorf("at least one payload is required (positional file or --platform <os>=<path>)")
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
	for _, r := range resolvedList {
		platforms[r.platform] = &packPayloadEntry{
			File:   r.entry,
			Name:   filepath.Base(r.src),
			Size:   r.size,
			SHA256: r.sha,
		}
	}
	manifestBytes, err := json.MarshalIndent(packManifest{
		Format:     "citrs",
		Version:    1,
		Kind:       "package",
		App:        packApp{Name: name, Slug: slug},
		AppVersion: strings.TrimSpace(opts.Version),
		Platforms:  platforms,
	}, "", "  ")
	if err != nil {
		return "", err
	}
	manifestBytes = append(manifestBytes, '\n')

	out := opts.Out
	if out == "" {
		out = slug + ".citrs"
	}
	if err := writeDeterministicCitrus(out, manifestBytes, resolvedList); err != nil {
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

func writeDeterministicCitrus(out string, manifest []byte, payloads []packResolved) error {
	// Sort payload entries by platform for byte-determinism.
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
directory is converted to .dmg via hdiutil when available.`,
	Args: cobra.ArbitraryArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		var payloads []packPayloadSpec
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
				return fmt.Errorf("unsupported directory payload %s (only macOS .app bundles; pass a payload file otherwise)", arg)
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
		fmt.Fprintf(cmd.OutOrStdout(), "  Next: publisher-cli scan %s && publisher-cli publish %s\n", out, out)
		return nil
	},
}

func init() {
	packCmd.Flags().StringVar(&packName, "name", "", "app display name (required)")
	packCmd.Flags().StringVar(&packSlug, "slug", "", "app slug (default: derived from --name)")
	packCmd.Flags().StringVar(&packVersion, "version", "", "app version label (stored as appVersion; manifest format version stays 1)")
	packCmd.Flags().StringVarP(&packOut, "out", "o", "", "output .citrs path (default: <slug>.citrs)")
	packCmd.Flags().StringArrayVar(&packPlatform, "platform", nil, "payload for a platform: <macos|windows|linux>=<path> (repeatable)")
}
