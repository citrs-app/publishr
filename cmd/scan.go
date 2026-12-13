package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"
)

var scanOut string
var scanFormat string

var scanCmd = &cobra.Command{
	Use:   "scan <artifact>",
	Short: "Run local pre-flight security/policy scans on an artifact",
	Long: `Scans a compiled desktop artifact (macOS .dmg/.pkg/.app/.zip,
Windows .exe/.msi/.zip, Linux .AppImage/.deb/.tar.gz/.zip, or a citrs
.citrs package) without uploading anything. Writes a signed
attestation JSON report to --out (default: scan-attestation.json).

Exit code is non-zero when a check fails (errors always; warnings
under --strict). Nothing is uploaded and no source code is read.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		report, findings, err := runScanPipeline(args[0], scanFormat, scanOut, false)
		if err != nil {
			return err
		}
		failed, errs, warns := gateFailed(findings)

		if flags.JSON {
			out := map[string]any{
				"artifact":        report.Artifact,
				"verdict":         report.Verdict,
				"risk_score":      report.RiskScore,
				"files_scanned":   report.FilesScanned,
				"errors":          errs,
				"warnings":        warns,
				"findings":        findings,
				"attestation_out": scanOut,
				"ruleset_version": report.Ruleset.Version,
				"ruleset_source":  report.Ruleset.Source,
			}
			data, _ := json.MarshalIndent(out, "", "  ")
			fmt.Fprintln(cmd.OutOrStdout(), string(data))
		} else {
			printFindings(findings)
			fmt.Fprintln(cmd.OutOrStdout(), "")
			fmt.Fprintf(cmd.OutOrStdout(), "Artifact:  %s (%s, %d bytes)\n", report.Artifact.Name, report.Artifact.Format, report.Artifact.Size)
			if report.Artifact.SHA256 != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "SHA-256:   %s\n", report.Artifact.SHA256)
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), "SHA-256:   (directory bundle — package it (.dmg/.pkg/.citrs) before publishing)")
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Scanned:   %d files · rules %s (%s)\n", report.FilesScanned, report.Ruleset.Version, report.Ruleset.Source)
			fmt.Fprintf(cmd.OutOrStdout(), "Attestation: %s (risk %d, verdict %s)\n", scanOut, report.RiskScore, report.Verdict)
			if errs == 0 && warns == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), renderOK("✓ Scan passed. Ready to publish: publisher-cli publish %s", args[0]))
			} else if failed {
				fmt.Fprintln(cmd.OutOrStdout(), renderErr("✗ Scan failed with %d error(s), %d warning(s). Fix the items above, then re-run.", errs, warns))
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), renderWarn("⚠ Scan passed with %d warning(s). Review them before publishing (or drop --strict).", warns))
			}
		}

		if failed {
			return &exitError{msg: fmt.Sprintf("scan failed: %d error(s), %d warning(s)", errs, warns)}
		}
		return nil
	},
}

func init() {
	scanCmd.Flags().StringVar(&scanOut, "out", "scan-attestation.json", "attestation report path")
	scanCmd.Flags().StringVar(&scanFormat, "format", "", "force artifact format (citrs, zip, tar.gz, dmg, pkg, exe, msi, deb, rpm, appimage, app, elf, macho, pe)")
}
