package cmd

import (
	"fmt"
	"os"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"
)

// Version is the CLI release version. Release builds inject it via
// -ldflags "-X github.com/citrs-app/publisher-cli/cmd.Version=vX.Y.Z"
// (see .goreleaser.yml). The store rejects attestations from CLI versions
// older than its published minimum.
var Version = "dev"

// DefaultStoreURL is the production citrs marketplace origin. It matches
// CITRS_STORE_API_URL's packaged default in citrs lab
// (apps/server/src/storeProxy.ts), so the CLI and the app agree on the
// store by default. Override with --store-url or CITRS_STORE_API_URL
// (e.g. https://localhost:3000 for the local mkcert marketplace).
const DefaultStoreURL = "https://sparkua.me"

// GlobalFlags carries the persistent flags shared by scan and publish.
type GlobalFlags struct {
	Strict   bool
	JSON     bool
	DryRun   bool
	Offline  bool
	StoreURL string
	Token    string
	NoColor  bool
}

var (
	flags GlobalFlags

	styleErr  = lipgloss.NewStyle().Foreground(lipgloss.Color("9")).Bold(true)
	styleOK   = lipgloss.NewStyle().Foreground(lipgloss.Color("10")).Bold(true)
	styleWarn = lipgloss.NewStyle().Foreground(lipgloss.Color("11"))
	styleDim  = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
)

// useColor reports whether styled output is appropriate: never in JSON
// mode, never when stdout is not a terminal, never with --no-color or
// NO_COLOR set.
func useColor() bool {
	if flags.JSON || flags.NoColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	return true
}

func renderErr(format string, args ...any) string {
	msg := fmt.Sprintf(format, args...)
	if useColor() {
		return styleErr.Render(msg)
	}
	return msg
}

func renderOK(format string, args ...any) string {
	msg := fmt.Sprintf(format, args...)
	if useColor() {
		return styleOK.Render(msg)
	}
	return msg
}

func renderWarn(format string, args ...any) string {
	msg := fmt.Sprintf(format, args...)
	if useColor() {
		return styleWarn.Render(msg)
	}
	return msg
}

func renderDim(format string, args ...any) string {
	msg := fmt.Sprintf(format, args...)
	if useColor() {
		return styleDim.Render(msg)
	}
	return msg
}

// storeURL resolves the effective store origin: flag > CITRS_STORE_API_URL
// env > production default. Trailing slashes are trimmed.
func storeURL() string {
	u := flags.StoreURL
	if u == "" {
		u = os.Getenv("CITRS_STORE_API_URL")
	}
	if u == "" {
		u = DefaultStoreURL
	}
	for len(u) > 0 && u[len(u)-1] == '/' {
		u = u[:len(u)-1]
	}
	return u
}

var rootCmd = &cobra.Command{
	Use:   "publisher-cli",
	Short: "Scan, attest, and publish desktop apps to the citrs store",
	Long: `publisher-cli scans a compiled macOS, Windows, or Linux artifact locally,
generates a cryptographically signed scan attestation, and uploads the
artifact plus attestation to the citrs store.

Only the compiled artifact is read. Your source tree is never inspected
or transmitted. The store re-verifies every attestation server-side:
local scans are evidence, not trust.`,
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return cmd.Help()
	},
}

// Execute runs the root command. Finding-gate failures (exitError)
// have already printed their remediation; other errors print once here.
func Execute() error {
	err := rootCmd.Execute()
	if err == nil {
		return nil
	}
	if _, ok := err.(*exitError); !ok {
		// Errors.Is unwraps too; plain type check covers our gate errors.
		if !isExitError(err) {
			fmt.Fprintln(os.Stderr, renderErr("✗ %v", err))
		}
	}
	return err
}

func isExitError(err error) bool {
	for err != nil {
		if _, ok := err.(*exitError); ok {
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func init() {
	pf := rootCmd.PersistentFlags()
	pf.BoolVar(&flags.Strict, "strict", false, "fail on warnings as well as errors")
	pf.BoolVar(&flags.JSON, "json", false, "machine-readable JSON output (for CI/CD)")
	pf.BoolVar(&flags.DryRun, "dry-run", false, "scan and attest only; never upload")
	pf.BoolVar(&flags.Offline, "offline", false, "use bundled rules/policy; never fetch updates")
	pf.StringVar(&flags.StoreURL, "store-url", "", "citrs store origin (default: $CITRS_STORE_API_URL or "+DefaultStoreURL+")")
	pf.StringVar(&flags.Token, "token", "", "store API token (default: $CITRS_STORE_TOKEN or login config)")
	pf.BoolVar(&flags.NoColor, "no-color", false, "disable styled terminal output")

	rootCmd.AddCommand(loginCmd)
	rootCmd.AddCommand(logoutCmd)
	rootCmd.AddCommand(whoamiCmd)
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(publishCmd)
	rootCmd.AddCommand(packCmd)
	rootCmd.AddCommand(linkGithubCmd)
	rootCmd.AddCommand(versionCmd)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the publisher-cli version",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		if flags.JSON {
			fmt.Fprintf(cmd.OutOrStdout(), "{\"version\":%q}\n", Version)
			return
		}
		fmt.Fprintln(cmd.OutOrStdout(), "publisher-cli "+Version)
	},
}
