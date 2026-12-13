// Command publisher-cli is the citrs developer publishing CLI.
//
// It scans a compiled desktop artifact locally (macOS, Windows, Linux),
// generates a cryptographically signed scan attestation, and uploads the
// artifact plus attestation to the citrs store ingestion API. Source code
// is never read or transmitted: only the compiled artifact is inspected.
package main

import (
	"embed"
	"os"

	"github.com/babAdamino/publisher-cli/cmd"
)

// bundledRules embeds the starter YARA rules and store policy so the
// binary works offline with no external files.
//
//go:embed rules
var bundledRules embed.FS

func init() {
	cmd.BundledRules = bundledRules
}

func main() {
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}
