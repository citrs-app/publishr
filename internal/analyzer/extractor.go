package analyzer

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Limits bound decompression work so a hostile archive cannot exhaust
// disk, memory, or time on the developer's machine.
type Limits struct {
	MaxFiles       int
	MaxTotalBytes  int64
	MaxSingleBytes int64
	MaxCompression float64 // max uncompressed/compressed ratio per entry
}

func DefaultLimits() Limits {
	return Limits{
		MaxFiles:       10000,
		MaxTotalBytes:  1 << 30, // 1 GiB
		MaxSingleBytes: 512 << 20,
		MaxCompression: 100,
	}
}

// CitrsLimits bounds extraction of .citrs packages: the 20 GiB
// per-project pool with no per-platform limits (entries are STORE, so
// the compression-ratio guard is only a backstop). File count mirrors
// the citrsApp packer cap. Extraction writes a full temp copy, so a
// hostile 20 GiB archive still costs bounded disk on the publisher's
// own machine — the same bound the packer already enforces.
func CitrsLimits() Limits {
	return Limits{
		MaxFiles:       65000,
		MaxTotalBytes:  20 << 30, // 20 GiB pool
		MaxSingleBytes: 20 << 30,
		MaxCompression: 100,
	}
}

// safeJoin joins dest and name, rejecting absolute paths and any path
// that escapes dest (zip-slip / tar-slip). Returns the cleaned absolute
// target inside dest.
func safeJoin(dest, name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("empty archive entry name")
	}
	if filepath.IsAbs(name) {
		return "", fmt.Errorf("absolute path in archive: %q", name)
	}
	clean := filepath.Clean(name)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path traversal in archive: %q", name)
	}
	target := filepath.Join(dest, clean)
	rel, err := filepath.Rel(dest, target)
	if err != nil {
		return "", err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes extraction directory: %q", name)
	}
	return target, nil
}

type extState struct {
	limits Limits
	files  int
	total  int64
}

func (s *extState) addFile(n int64) error {
	s.files++
	if s.files > s.limits.MaxFiles {
		return fmt.Errorf("archive exceeds max files (%d)", s.limits.MaxFiles)
	}
	s.total += n
	if s.total > s.limits.MaxTotalBytes {
		return fmt.Errorf("archive exceeds max total size (%d bytes)", s.limits.MaxTotalBytes)
	}
	if n > s.limits.MaxSingleBytes {
		return fmt.Errorf("entry exceeds max single size (%d bytes)", s.limits.MaxSingleBytes)
	}
	return nil
}

// writeEntry streams r to target with owner-only permissions, enforcing
// the single-file cap while copying (headers can lie).
func writeEntry(target string, r io.Reader, limits Limits) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(f, io.LimitReader(r, limits.MaxSingleBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	st, err := os.Stat(target)
	if err != nil {
		return err
	}
	if st.Size() > limits.MaxSingleBytes {
		return fmt.Errorf("entry %q exceeds max single size (%d bytes)", target, limits.MaxSingleBytes)
	}
	return nil
}

// ExtractZip extracts a ZIP archive (including .citrs packages) into
// destDir. Returns extracted file paths relative to destDir.
func ExtractZip(r io.ReaderAt, size int64, destDir string, limits Limits) ([]string, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("open zip: %w", err)
	}
	st := &extState{limits: limits}
	var out []string
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		// Reject symlinks/devices outright: following them could write
		// outside destDir on a later entry.
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 || mode&os.ModeDevice != 0 || mode&os.ModeNamedPipe != 0 || mode&os.ModeSocket != 0 {
			return nil, fmt.Errorf("refusing special file in archive: %q", f.Name)
		}
		target, err := safeJoin(destDir, f.Name)
		if err != nil {
			return nil, err
		}
		if err := st.addFile(int64(f.UncompressedSize64)); err != nil {
			return nil, err
		}
		if f.CompressedSize64 > 0 && f.UncompressedSize64 > 0 {
			ratio := float64(f.UncompressedSize64) / float64(f.CompressedSize64)
			if ratio > limits.MaxCompression {
				return nil, fmt.Errorf("entry %q looks like a decompression bomb (ratio %.0fx)", f.Name, ratio)
			}
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("open entry %q: %w", f.Name, err)
		}
		err = writeEntry(target, rc, limits)
		rc.Close()
		if err != nil {
			return nil, err
		}
		out = append(out, f.Name)
	}
	return out, nil
}

// ExtractTarGz extracts a .tar.gz stream into destDir.
func ExtractTarGz(r io.Reader, destDir string, limits Limits) ([]string, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()
	return extractTar(gz, destDir, limits)
}

func extractTar(r io.Reader, destDir string, limits Limits) ([]string, error) {
	tr := tar.NewReader(r)
	st := &extState{limits: limits}
	var out []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar: %w", err)
		}
		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			target, err := safeJoin(destDir, hdr.Name)
			if err != nil {
				return nil, err
			}
			if err := st.addFile(hdr.Size); err != nil {
				return nil, err
			}
			if err := writeEntry(target, tr, limits); err != nil {
				return nil, err
			}
			out = append(out, hdr.Name)
		case tar.TypeDir:
			if _, err := safeJoin(destDir, hdr.Name); err != nil {
				return nil, err
			}
		case tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			return nil, fmt.Errorf("refusing special file in archive: %q", hdr.Name)
		default:
			// Unknown entry types are skipped, never materialized.
		}
	}
	return out, nil
}

// ExtractDeb extracts a Debian .deb (ar archive). control.tar.* members
// are decompressed when gzip/plain tar (install scripts are high-value
// policy targets); data.tar.* members are decompressed when gzip/plain
// tar, otherwise the raw member is preserved for byte-level scanning
// (modern .xz/.zst debs) under data-member/<name>. Returns extracted
// paths relative to destDir.
func ExtractDeb(r io.ReaderAt, size int64, destDir string, limits Limits) ([]string, error) {
	// ar format: 8-byte magic, then 60-byte member headers
	// (name16, mtime12, uid6, gid6, size10, magic2) + data (2-byte pad
	// when odd). Names >=16 chars use the "//" string table; we only
	// need the standard members below.
	hdr := make([]byte, 8)
	if _, err := r.ReadAt(hdr, 0); err != nil {
		return nil, fmt.Errorf("read deb: %w", err)
	}
	if string(hdr) != "!<arch>\n" {
		return nil, fmt.Errorf("not a deb (bad ar magic)")
	}
	var out []string
	off := int64(8)
	for off+60 <= size {
		head := make([]byte, 60)
		if _, err := r.ReadAt(head, off); err != nil {
			return nil, err
		}
		name := strings.TrimSpace(string(head[0:16]))
		var memberSize int64
		if _, err := fmt.Sscanf(strings.TrimSpace(string(head[48:58])), "%d", &memberSize); err != nil {
			return nil, fmt.Errorf("parse deb member size: %w", err)
		}
		dataOff := off + 60

		switch {
		case name == "control.tar.gz" || name == "control.tar.xz" || name == "control.tar.zst" || strings.HasPrefix(name, "control.tar"):
			sub := filepath.Join(destDir, "control")
			if err := os.MkdirAll(sub, 0o700); err != nil {
				return nil, err
			}
			files, err := extractTarMember(r, dataOff, memberSize, name, sub, limits)
			if err != nil {
				if strings.HasSuffix(name, ".gz") || name == "control.tar" {
					return nil, err
				}
				// xz/zst control: preserve raw bytes for scanning.
				raw, werr := writeRawMember(r, dataOff, memberSize, name, sub, limits)
				if werr != nil {
					return nil, werr
				}
				out = append(out, "control/"+raw)
				break
			}
			for _, f := range files {
				out = append(out, "control/"+f)
			}
		case strings.HasPrefix(name, "data.tar"):
			sub := filepath.Join(destDir, "data")
			if err := os.MkdirAll(sub, 0o700); err != nil {
				return nil, err
			}
			files, err := extractTarMember(r, dataOff, memberSize, name, sub, limits)
			if err != nil {
				if strings.HasSuffix(name, ".gz") || name == "data.tar" {
					return nil, err
				}
				raw, werr := writeRawMember(r, dataOff, memberSize, name, sub, limits)
				if werr != nil {
					return nil, werr
				}
				out = append(out, "data/"+raw)
				break
			}
			for _, f := range files {
				out = append(out, "data/"+f)
			}
		}

		off = dataOff + memberSize
		if memberSize%2 == 1 {
			off++
		}
	}
	return out, nil
}

func extractTarMember(r io.ReaderAt, off, size int64, name, sub string, limits Limits) ([]string, error) {
	sr := io.NewSectionReader(r, off, size)
	if strings.HasSuffix(name, ".gz") {
		return ExtractTarGz(sr, sub, limits)
	}
	if name == "control.tar" || name == "data.tar" {
		return extractTar(sr, sub, limits)
	}
	return nil, fmt.Errorf("unsupported compression for %s", name)
}

func writeRawMember(r io.ReaderAt, off, size int64, name, sub string, limits Limits) (string, error) {
	target, err := safeJoin(sub, "raw-"+name)
	if err != nil {
		return "", err
	}
	sr := io.NewSectionReader(r, off, size)
	if err := writeEntry(target, sr, limits); err != nil {
		return "", err
	}
	return "raw-" + name, nil
}

// WipeDir best-effort overwrites regular files in dir then removes the
// tree. Scan temp dirs must always be wiped (defer in callers) even on
// failure/panic paths; overwriting is defense-in-depth on top of
// RemoveAll, not a guarantee against SSD wear-leveling remnants — the
// threat model is other local users/processes after exit.
func WipeDir(dir string) error {
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() == 0 {
			return nil
		}
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return nil
		}
		zeros := make([]byte, 64<<10)
		var left int64 = info.Size()
		for left > 0 {
			n := int64(len(zeros))
			if left < n {
				n = left
			}
			if _, err := f.Write(zeros[:n]); err != nil {
				break
			}
			left -= n
		}
		_ = f.Sync()
		_ = f.Close()
		return nil
	})
	return os.RemoveAll(dir)
}
