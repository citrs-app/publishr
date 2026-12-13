#!/bin/sh
# Generates ./rules-manifest.json pinning the bundled rules/policy
# by SHA-256. Uploaded with each GitHub release; publisher-cli's
# updater verifies fetched rules against these hashes before use.
# Written to the repo root (NOT dist/): GoReleaser v2 runs before
# hooks after --clean and then rejects a non-empty dist dir.
set -eu

OUT="${MANIFEST_OUT:-rules-manifest.json}"

sha() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

VERSION="$(git describe --tags --abbrev=0 2>/dev/null || echo dev)"
RULES_SHA="$(sha rules/malware-lite.yar)"
FULL_SHA="$(sha rules/malware-full.yar)"
POLICY_SHA="$(sha rules/store_policy.json)"
MIN_CLI="$(sed -n 's/.*"min_cli_version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' rules/store_policy.json | head -n1)"

cat > "$OUT" <<EOF
{
  "version": "${VERSION}",
  "rules_sha256": "${RULES_SHA}",
  "rules_full_sha256": "${FULL_SHA}",
  "policy_sha256": "${POLICY_SHA}",
  "min_cli_version": "${MIN_CLI:-0.1.0}"
}
EOF

echo "wrote ${OUT} (version ${VERSION})"

# Sign when the release key is present (CI secret). Unsigned manifests
# are refused by the CLI updater outside local development.
if [ -n "${PUBLISHER_RULES_SIGNING_KEY:-}" ]; then
  go run ./scripts/signmanifest
else
  echo "PUBLISHER_RULES_SIGNING_KEY unset; manifest unsigned (local dev only)"
fi
