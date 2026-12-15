package cmd

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/citrs-app/publishr/internal/analyzer"
	"github.com/citrs-app/publishr/internal/uploader"
	"github.com/spf13/cobra"
)

// Size policy (mirrors the server in citrs app/lib/publisher-attestation.ts
// and citrs-package.ts): each platform version — one native payload, or
// the web bundle total — is capped at 5 GiB. A package may carry up to
// four platform versions (macos, windows, linux, web), so the total
// package ceiling is 20 GiB. Most developers ship one or two platforms;
// the ceiling is a max, not an expectation. The store must
// stream-ingest at this size (direct-to-R2 + validate from R2); client
// caps are policy, the server envelope is Phase 2 work. Entries above
// 4 GiB use ZIP64 (archive/zip writes and reads it transparently).
const perPlatformMaxBytes = 5 << 30
const publishMaxBytes = 4 * perPlatformMaxBytes

// checkPlatformSize enforces the per-platform 5 GiB limit for one
// payload (or the web bundle total).
func checkPlatformSize(label string, size int64) error {
	if size > perPlatformMaxBytes {
		return fmt.Errorf("%s is %d bytes (%.1f GiB); per-platform limit is %d GiB — trim this platform's payload (other platforms are unaffected)", label, size, float64(size)/(1<<30), perPlatformMaxBytes>>30)
	}
	return nil
}

var publishYes bool
var publishOut string
var publishProjectID string
var publishName string
var publishSlug string
var publishCategoryID string
var publishRotateKey bool
var publishAccess string

var publishCmd = &cobra.Command{
	Use:   "publish <artifact>",
	Short: "Scan, attest, sign, and upload an artifact to the citrs store",
	Long: `Full pipeline: refresh rules/policy (unless --offline), run all local
scans, generate and sign the attestation, verify the store token, then
upload the artifact (.citrs package) plus attestation to
POST /api/desktop/publish. Fails fast: any failed check aborts before
upload with actionable remediation. With --dry-run (or the global
--dry-run flag), stops after attestation and never uploads.

The artifact must be a .citrs package (payloads for macOS/Windows/
Linux and/or a static web bundle under web/ inside). Pack raw
installers first with the citrs packer, or publish a .citrs built by
citrs lab's app pipeline.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		artifact := args[0]
		ctx := cmd.Context()
		out := cmd.OutOrStdout()

		// Publish caps total package size at 20 GiB (per-platform
		// 5 GiB each; server enforces the same caps with HTTP 413;
		// streamed direct-to-R2 ingestion is required server-side
		// beyond the buffered envelope). `scan` has no cap.
		if st, err := os.Stat(artifact); err == nil && st.Size() > publishMaxBytes {
			return fmt.Errorf("artifact is %d bytes (%.1f GiB); publish cap is %d GiB total (5 GiB per platform) — split payloads or wait for streamed uploads. `publishr scan %s` still works for pre-flight.", st.Size(), float64(st.Size())/(1<<30), publishMaxBytes>>30, artifact)
		}

		// Publish accepts only .citrs packages (the store's ingestion
		// format). Reject raw/opaque payloads before token checks or
		// scanning so failures are instant and actionable.
		if err := enforceCitrs(artifact); err != nil {
			return err
		}

		if !flags.DryRun {
			if _, err := ensureToken(ctx); err != nil {
				return err
			}
		}

		report, findings, err := runScanPipeline(artifact, scanFormat, publishOut, true)
		if err != nil {
			return err
		}
		failed, errs, warns := gateFailed(findings)
		if !flags.JSON {
			printFindings(findings)
		}
		if failed {
			if flags.JSON {
				data, _ := json.Marshal(map[string]any{"uploaded": false, "reason": "scan-failed", "errors": errs, "warnings": warns, "verdict": report.Verdict, "risk_score": report.RiskScore, "findings": findings})
				fmt.Fprintln(out, string(data))
			} else {
				fmt.Fprintln(cmd.ErrOrStderr(), renderErr("✗ Publish aborted before upload: %d error(s), %d warning(s). Fix the items above, then re-run.", errs, warns))
			}
			return &exitError{msg: "publish aborted: scan failed"}
		}
		if report.Artifact.SHA256 == "" {
			return fmt.Errorf("directory bundles cannot be published directly; package the .app into a .dmg/.pkg or .citrs package first, then publish the package")
		}

		attestationJSON, err := report.JSON()
		if err != nil {
			return err
		}

		if flags.DryRun {
			if flags.JSON {
				data, _ := json.Marshal(map[string]any{"uploaded": false, "dry_run": true, "verdict": report.Verdict, "risk_score": report.RiskScore, "artifact_sha256": report.Artifact.SHA256, "attestation_out": publishOut})
				fmt.Fprintln(out, string(data))
			} else {
				fmt.Fprintln(out, renderOK("✓ Dry run complete. Attestation written to %s (risk %d, verdict %s). Nothing uploaded.", publishOut, report.RiskScore, report.Verdict))
			}
			return nil
		}

		if !publishYes && !flags.JSON {
			fmt.Fprintf(out, "Publish %s (%s) to %s? [y/N] ", report.Artifact.Name, shortSHA(report.Artifact.SHA256), storeURL())
			reader := bufio.NewReader(os.Stdin)
			ans, _ := reader.ReadString('\n')
			if strings.TrimSpace(strings.ToLower(ans)) != "y" && strings.TrimSpace(strings.ToLower(ans)) != "yes" {
				fmt.Fprintln(out, renderWarn("Aborted. Nothing uploaded (attestation kept at %s).", publishOut))
				return &exitError{msg: "publish cancelled by user"}
			}
		}

		client := &uploader.Client{
			StoreURL: storeURL(),
			TokenFunc: func(ctx context.Context) (string, error) {
				return ensureToken(ctx)
			},
		}
		result, err := client.Publish(ctx, uploader.PublishRequest{
			ArtifactPath:     artifact,
			AttestationJSON:  attestationJSON,
			ArtifactSHA256:   report.Artifact.SHA256,
			ArtifactSize:     report.Artifact.Size,
			ProjectID:        publishProjectID,
			Name:             publishName,
			Slug:             publishSlug,
			CategoryID:       publishCategoryID,
			Access:           publishAccess,
			RotateSigningKey: publishRotateKey,
		})
		if err != nil {
			return err
		}

		if flags.JSON {
			data, _ := json.Marshal(map[string]any{
				"uploaded": true, "project_id": result.Project.ID, "slug": result.Project.Slug,
				"url": result.URL, "artifact_sha256": report.Artifact.SHA256,
				"attestation_sha256": result.AttestationSHA, "verdict": report.Verdict,
				"scan_id": result.ScanID, "scan_status": result.ScanStatus,
			})
			fmt.Fprintln(out, string(data))
			return nil
		}
		fmt.Fprintln(out, renderOK("✓ Published %s to the citrs store.", report.Artifact.Name))
		if result.Project.ID != "" {
			fmt.Fprintf(out, "  Project:  %s\n", result.Project.ID)
		}
		if result.URL != "" {
			fmt.Fprintf(out, "  URL:      %s\n", result.URL)
		}
		fmt.Fprintf(out, "  Attestation: %s (signed, SHA-256 %s…)\n", publishOut, shortSHA(report.Artifact.SHA256))
		if result.ScanID != "" {
			status := result.ScanStatus
			if status == "" {
				status = "pending_scan"
			}
			fmt.Fprintf(out, "  Server rescan: %s (%s) — nothing is live until the server-side scan passes and promotes the release.\n", status, result.ScanID)
		}
		if publishRotateKey {
			fmt.Fprintln(out, renderWarn("  Signing key rotated: the store now binds attestations to your new key. Other devices with the old key will be rejected until they rotate too."))
		}
		return nil
	},
}

func init() {
	publishCmd.Flags().BoolVar(&publishYes, "yes", false, "skip confirmation prompt")
	publishCmd.Flags().StringVar(&publishOut, "out", "scan-attestation.json", "attestation report path")
	publishCmd.Flags().StringVar(&publishProjectID, "project-id", "", "update this existing project (default: create new)")
	publishCmd.Flags().StringVar(&publishName, "name", "", "app name (create mode)")
	publishCmd.Flags().StringVar(&publishSlug, "slug", "", "app slug (create mode)")
	publishCmd.Flags().StringVar(&publishCategoryID, "category-id", "", "store category ID (create mode)")
	publishCmd.Flags().BoolVar(&publishRotateKey, "rotate-signing-key", false, "replace the signing key bound to your account (use after key loss/rotation; other devices must rotate too)")
	publishCmd.Flags().StringVar(&publishAccess, "access", "public", "access level after promotion: public|tester")
}

// enforceCitrs rejects anything that is not a .citrs archive (zip with
// a root citrs.json) before publish scans or uploads. Raw payloads
// must go through `publishr pack` first — the store only ingests
// .citrs packages, and opaque containers cannot be inspected deeply.
func enforceCitrs(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat artifact: %w", err)
	}
	ext := strings.ToLower(filepath.Ext(path))
	platformHint := map[string]string{
		".dmg": "macos", ".pkg": "macos", ".mpkg": "macos",
		".exe": "windows", ".msi": "windows", ".msix": "windows",
		".appimage": "linux", ".deb": "linux", ".rpm": "linux", ".sh": "linux",
	}[ext]
	packHint := "publishr pack --name \"My App\" --platform <macos|windows|linux>=<payload> (or --web <dir> for a web bundle)"
	if platformHint != "" {
		packHint = fmt.Sprintf("publishr pack --name \"My App\" --platform %s=%s", platformHint, path)
	}
	if st.IsDir() {
		return fmt.Errorf("publish requires a .citrs package; %s is a directory. Package it first:\n  %s", path, packHint)
	}
	header := make([]byte, 512)
	if f, err := os.Open(path); err == nil {
		n, _ := f.Read(header)
		header = header[:n]
		f.Close()
	}
	format := analyzer.DetectFormat(path, header, false)
	if ext == ".citrs" || format == analyzer.FormatCitrs || format == analyzer.FormatZip {
		if zipHasCitrsJSON(path) {
			return nil
		}
		return fmt.Errorf("publish requires a .citrs package: %s is not a valid .citrs archive (no citrs.json at zip root). Repackage:\n  %s", path, packHint)
	}
	extLabel := ""
	if ext != "" {
		extLabel = " (" + ext + ")"
	}
	return fmt.Errorf("publish requires a .citrs package (got %s%s); raw payloads are not published directly. Package it first:\n  %s", format, extLabel, packHint)
}

func zipHasCitrsJSON(path string) bool {
	r, err := zip.OpenReader(path)
	if err != nil {
		return false
	}
	defer r.Close()
	for _, f := range r.File {
		if f.Name == "citrs.json" {
			return true
		}
	}
	return false
}
