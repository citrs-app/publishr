# publishr

The citrs developer publishing CLI. It scans a compiled **desktop** artifact (macOS, Windows, Linux) locally, generates a cryptographically signed **scan attestation**, and uploads the artifact + attestation to the citrs store (`POST /api/desktop/publish` on `https://sparkua.me`).

Only the compiled artifact is read. Your source tree is never inspected or transmitted.

## Install

Any of:

```sh
# From source (Go 1.23+):
go install github.com/citrs-app/publishr@latest

# Or download a release binary for your OS from GitHub Releases
# (publishr_<version>_<os>_<arch>.tar.gz / .zip), verify it
# against checksums.txt, and put `publishr` on your PATH.

# Or build from a checkout:
git clone https://github.com/citrs-app/publishr.git
cd publishr && go build -o publishr .
```

Inside the citrs lab desktop app, the Lab tab installs the CLI for you (staged with the app build — see [Lab integration](#lab-integration)). Standalone terminal use works identically.

The binary is a single static Go program (`CGO_ENABLED=0`): no Python/Java, no native libraries, no administrator rights. Runs on macOS, Windows, and Linux.

## Quick start

```sh
publishr login                      # browser sign-in (Clerk), one time
publishr scan ./my-app.citrs        # local pre-flight only
publishr publish ./my-app.citrs     # scan -> attest -> sign -> upload
publishr publish --dry-run ./my-app.citrs
```

`publish` creates a new store app by default (`--name`, `--slug`, `--category-id` as needed) and updates an existing one with `--project-id <id>`.

## Login & CI

`login` runs the same loopback PKCE handoff the citrs desktop app uses: it opens `https://sparkua.me/auth/citrs-lab`, you sign in with your citrs (Clerk) account, and the CLI stores a per-device credential in `~/.config/publishr/config.json` (mode `0600`, alongside your attestation signing key). Per run it exchanges that credential for a 2-hour write-scoped token automatically.

For CI/CD, capture the device credential once (`publishr login` on your machine, then copy `device_sign` from the config) and set it in your CI secrets:

```sh
CITRS_DEVICE_SIGN=... publishr publish --yes ./my-app.citrs
```

Use `--json` for machine-readable output and `--yes` to skip the confirmation prompt in automation. Never commit the config file or credential.

## Scan

```sh
publishr scan [--strict] [--json] [--offline] [--format <fmt>] [--out scan-attestation.json] <artifact>
```

Checks, in order: archive safety (zip-slip, decompression bombs, special files), format parsing, `citrs.json` manifest + payload size/SHA-256 verification, macOS `Info.plist`/entitlements policy, Debian maintainer-script dangers, code-signature presence (Mach-O `LC_CODE_SIGNATURE`, PE Authenticode table), YARA malware rules, and hardcoded-secret / cleartext-endpoint / high-entropy detection. Every finding prints a concrete fix. Exit code is non-zero on errors (and on warnings with `--strict`).

`scan` always writes the signed `scan-attestation.json` (even on failure — it's your evidence trail). `publish` re-runs the whole pipeline and **aborts before upload** if any check fails.

### Supported formats

| Input | Handling |
| --- | --- |
| `.citrs` package | Full: manifest + per-platform payload hash/size/ext verification, inner payloads scanned; static web bundles (`web/` + `web.entry/fileCount/bytes`) verified the same way — web-only packages need no platform payload |
| `.zip`, `.tar.gz`, `.deb` | Extracted safely (path-traversal + bomb caps); contents scanned; `.deb` control scripts checked |
| `.app` bundle (directory) | Walked directly: `Info.plist`, `.entitlements`, all files scanned. Package it (`.dmg`/`.pkg`/`.citrs`) before publishing |
| `.exe`, bare ELF/Mach-O/PE | Raw byte scan (YARA/secrets) + signature presence checks |
| `.AppImage`, `.sh` | Raw byte scan |
| `.dmg`, `.pkg`, `.msi`, `.rpm` | **Opaque containers**: no free pure-Go readers exist, so these are scanned as raw bytes (hash, YARA, entropy/secrets over the byte stream) and flagged `container-opaque` (info). Inner payloads are *not* inspected — wrap the inner `.app`/`.exe`/`.deb` in a `.citrs` package for full coverage |

Per-file scanning caps at 256 MiB (larger files are scanned to the cap and reported). Temp extraction directories are wiped on every exit path.

### YARA rules

The bundled pure-Go engine covers the subset used by `rules/malware-lite.yar`: `meta`, string literals (`ascii`/`wide`/`nocase`), hex strings with `??`, regex strings, and conditions over string ids, `any/all/N of them`, `filesize`, and `uint16/32` reads. Module conditions (`pe.*`, `elf.*`, …), hex jumps, and `fullword`/`xor`/`base64` modifiers are rejected at compile time with a clear error rather than silently passing. One string definition per line. To adopt full YARA-X, implement the same `ScanBytes` interface against the YARA-X Rust crate behind a build tag — the bundled rules are written within the intersection of both engines.

Rules auto-update from the latest GitHub release (`rules-manifest.json` + SHA-256 verification, cached under your user cache dir) unless `--offline` is passed, in which case the rules embedded in the binary are used. Override the source with `CITRS_RULES_URL`.

## Pack

```sh
publishr pack --name "My App" [--slug my-app] [--version 1.2.3]
  [--platform macos=./MyApp.dmg] [--platform windows=./setup.exe]
  [--platform linux=./my-app.AppImage] [--web ./dist] [-o my-app.citrs] <payload>...
```

Builds a deterministic STORE-only `.citrs` zip: `citrs.json` (per-payload size + SHA-256 computed from the actual bytes) plus payloads under `payload/<platform>/`. Platform is inferred from extension (.dmg/.pkg → macos, .exe/.msi → windows, .AppImage/.deb/.rpm/.sh → linux) or set explicitly with `--platform <os>=<path>`. A macOS `.app` directory is converted to `.dmg` via `hdiutil` when available.

A static web bundle packs with `--web <dir>` (a directory with `index.html` at its root): files land under `web/` and `citrs.json` records `web: {entry, fileCount, bytes}` — the same shape citrs lab's app pipeline emits. Web-only packages (no platform payloads) and mixed web+native packages are both valid; pack fails fast when any platform payload (or the web bundle) exceeds the 5 GiB per-platform limit (20 GiB package total max across macos/windows/linux/web; most developers ship one or two platforms). Scan verifies the web entry exists, file count/byte totals match the archive, and warns on dangerous sinks (`eval(`, `new Function(`, `javascript:` URIs) in shipped HTML/JS.

`publish` accepts **only** `.citrs` archives and rejects raw/opaque payloads (`.dmg`, `.pkg`, `.msi`, `.rpm`, bare binaries) immediately with the pack command to run. `scan` still accepts raw formats for pre-flight feedback, where opaque containers are reported informationally; under publish they are errors.

Files larger than 256 MiB are scanned through a streaming window scanner (4 MiB windows, 64 KiB overlap, constant memory) instead of being truncated, so multi-gigabyte payloads are fully covered for patterns up to the overlap size.

## Publish

```sh
publishr publish [--dry-run] [--strict] [--json] [--offline] [--yes]
  [--project-id <id> | --name <n> --slug <s> --category-id <c>]
  [--out scan-attestation.json] <artifact.citrs>
```

Pipeline: refresh rules/policy → scan → build attestation → sign (Ed25519, your per-device key from `login`) → upload artifact + attestation → store verifies → project created/updated.

Global flags (all commands): `--strict`, `--json`, `--dry-run`, `--offline`, `--store-url <origin>` (default `$CITRS_STORE_API_URL` or `https://sparkua.me`; use `https://localhost:3000` against the local marketplace), `--token`, `--no-color`.

## Security model (zero trust)

The scanner runs on your machine, so the store assumes it can be bypassed. Concretely:

- Every upload carries `scan-attestation.json`: artifact SHA-256 + size, rule-set and policy digests, CLI version, timestamps, findings, risk score, verdict — signed with your Ed25519 key (public key embedded in the attestation).
- The store (`POST /api/desktop/publish`) **recomputes the artifact SHA-256**, verifies the signature over the canonical payload, enforces a minimum CLI version (HTTP 426), rejects stale attestations (>7 days) and `fail` verdicts, and archives the attestation in R2 (`attestations/<project>/<sha>.json`) for asynchronous audit. Findings with `warn` verdict are accepted and archived — the store can review them after the fact and pull a release.
- Secrets found by the scanner are **redacted** in all output (detector type + 4-char prefix only) and never uploaded beyond the artifact itself, which you chose to publish.
- The server is the authority. Treat a passing local scan as evidence, not a guarantee of acceptance: the store may still reject for policy reasons it reports in the upload response.

Signing keys live in your OS keychain (macOS Keychain / Windows Credential Manager / Linux Secret Service via go-keyring, pure Go) when available, falling back to the 0600 `publishr` config file with a warning on headless systems (`CITRS_KEYRING=off` forces file storage, e.g. CI). `publishr logout` revokes the device credential server-side and deletes local secrets.

Keyless CI: inside GitHub Actions, `ensureToken` exchanges an Actions OIDC JWT at `POST /api/desktop/auth/oidc` for a short-lived publish token (no long-lived secret in CI). The GitHub subject must be linked once while deviceSign-authenticated: `publishr link-github` (run in Actions). The store verifies the JWT against GitHub's JWKS, pins repository `citrs-app/publishr`, and mints only for the linked account.

Presigned quarantine uploads (v0.3.0+): `publish` uses init -> direct-to-R2 PUT (checksum-bound, streamed, no Worker buffering) -> commit. Nothing is live until the four-engine server rescan passes; `warn` verdicts wait for admin approval. The legacy multipart path remains as fallback for older servers.

## Lab integration

citrs lab ships `publishr` staged next to its other helper binaries (`cloudflared`, Cua driver) via `scripts/lib/publisherCli.ts` in the citrsApp repo, and `packages/shared/src/publisherCli.ts` resolves it (env override `CITRS_LAB_PUBLISHER_CLI_PATH`, else the staged resource). The Lab tab's install action runs it for sign-in/scan/publish handoff.

## Development

```sh
go build ./...     # static binary: CGO_ENABLED=0 go build
go vet ./...
go test ./...      # extractor, YARA (EICAR), secrets, manifest, attestation, uploader, updater
```

Releases are cut by tagging `vX.Y.Z` (or a prerelease); GoReleaser (`.github/workflows/release.yml`) builds macOS/Linux/Windows binaries, `checksums.txt`, and the Ed25519-signed `rules-manifest.json` + `malware-lite.yar` + `malware-full.yar` / `store_policy.json` assets the updater consumes. The only other workflow is `publisher-scan.yml` (server-side rescan, see Security model). There is deliberately no CI workflow: `go test ./...` runs locally and in the release path, and public-repo Actions minutes stay dedicated to releases and rescans.

## Cost model

The system runs entirely on expenses citrs already has — Cloudflare Workers + R2 (+ the existing Neon database and Clerk auth). No per-scan SaaS, no paid CI minutes (public repo), no external signing service:

- Per publish: one Worker invocation (hash + signature verify) bounded by the 5 GiB per-platform cap (20 GiB package total across macos/windows/linux/web) and 10 publishes/developer/day rate limit; R2 stores the package once plus a small attestation JSON.
- Per rescan: one GitHub Actions run on free public-repo minutes, two local engines, result posted back to the admin endpoint.
- Distribution: release binaries are free to host; Lab-staged binaries ship inside the desktop app the developer already has.

Caps exist so a single abusive account cannot turn ingestion into an unbounded bill: size cap (413), daily publish budget (429), and replay rejection (409) all fail before storage.

## Repository layout

```text
cmd/            cobra commands: root (flags), login/logout/whoami, scan, publish
internal/analyzer/    safe extraction, format/manifest/policy checks, YARA engine, secret scanner
internal/attestation/ deterministic signed scan reports
internal/uploader/    multipart upload to /api/desktop/publish
internal/updater/     hash-verified rule/policy updates with bundled fallback
rules/          malware-lite.yar (embedded) + malware-full.yar (server rescan) + store_policy.json
scripts/        release manifest generator
```

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `store rejected the token` | `publishr login` again (tokens last 2h; device credential slides 10 days) |
| HTTP 426 version too old | Update: download the latest release binary (store enforces `min_cli_version`) |
| `Attestation signature is invalid` | Package changed after scanning — re-run `publish` (it re-scans) |
| Rule update fell back to bundled | Check network / `CITRS_RULES_URL`; scans still run and the attestation records which ruleset ran |
| `.dmg/.pkg/.msi` shows `container-opaque` | Expected (info). Wrap the inner payload in `.citrs` for full inspection |
