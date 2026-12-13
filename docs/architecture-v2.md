# Architecture v2 — quarantine-first ingestion

Status: implemented in v0.3.0 (2026-12-13), pending Worker deploy of the citrs-side endpoints.
Stack unchanged: Cloudflare Workers + R2 + Neon + Clerk identities,
GitHub Actions (free, public repo) as the ephemeral Linux scanner.
No new vendors, no always-on servers, no paid services.

## Principles

1. **Nothing is live on upload.** Bytes land in a private
   `quarantine/` R2 prefix. Promotion to the public release keyspace
   happens only after the server-side rescan passes.
2. **Client attestation = non-repudiation, not a verdict.** The store
   verifies the Ed25519 signature (proof of who built it, key-bound to
   their account) and archives it. The publish decision comes only
   from the server-side scan.
3. **Worker never buffers artifacts.** Upload goes client → R2 via
   presigned URL; validation metadata comes from the scanner.
4. **`warn` does not auto-publish.** Pass → publish. Warn → needs
   human approval. Fail → rejected, quarantine object deleted.

## Database changes (Neon, migration 034)

Existing `publish_scans.status` text column gains values (no CHECK to
alter): `initiated → pending_scan → scanning → published | needs_review | rejected`.

```sql
ALTER TABLE publish_scans ADD COLUMN IF NOT EXISTS r2_key TEXT;        -- quarantine object key
ALTER TABLE publish_scans ADD COLUMN IF NOT EXISTS final_key TEXT;     -- promoted release key
ALTER TABLE publish_scans ADD COLUMN IF NOT EXISTS scanner_verdict TEXT; -- pass|warn|fail (scanner-reported)
CREATE INDEX IF NOT EXISTS idx_publish_scans_status_created
  ON publish_scans (status, created_at);

ALTER TABLE github_oidc_links ADD COLUMN IF NOT EXISTS repository TEXT;
ALTER TABLE github_oidc_links ADD COLUMN IF NOT EXISTS repository_owner TEXT;
```

`projects.publisher_scan_status` values map: `pending_scan` while
queued/scanning/needs_review, `published` after promotion, `failed`
after rejection (install routes already gate on this column; legacy
default `passed` keeps pre-v2 projects live).

Cleanup: a daily scheduled GitHub workflow deletes `quarantine/`
objects whose scan is `initiated` >24h (abandoned uploads) or
`rejected` >7d, by listing scans via an admin endpoint. $0.

## API changes (Worker, citrs repo)

| Endpoint | Change |
|---|---|
| `POST /api/desktop/publish/init` | **New.** App-token/OIDC auth, key-binding + replay + rate checks (same as today). Creates `publish_scans` row (status `initiated`), returns `{publish_id, upload_url, expires_at}`. Presigned PUT URL for `quarantine/<publish_id>.citrs`, 1h expiry, signed with `x-amz-checksum-sha256` required |
| `PUT <upload_url>` | Client → R2 directly. R2 computes/stores SHA-256 checksum |
| `POST /api/desktop/publish/commit` | **New.** `{publish_id, attestation}`. Verifies: auth, signature over canonical payload, key binding, freshness, verdict≠fail (client claim), replay, and `HEAD` object checksum == attestation artifact SHA-256. → status `pending_scan`, dispatch scanner (existing GH dispatch) |
| `POST /api/desktop/publish` (legacy) | Kept one release for rollback; CLI prefers init-flow, falls back on 404 |
| `POST /api/admin/publisher/scan-result` | Extended: accepts `verdict: pass\|warn\|fail` + `entries[]` (platform/file/size/sha256/offset/length from scanner-side package validation). Pass → promote (below). Warn → `needs_review`. Fail → `rejected` + delete quarantine object + tester demotion |
| `POST /api/admin/publisher/approve` | **New.** Admin key. `needs_review` → promote exactly like pass (manual approval path) |
| `POST /api/desktop/auth/oidc` | Repo pinning fix (below) |
| `POST /api/desktop/auth/link-github` | Stores `repository` + `repository_owner` claims from the verified token |

Promotion (inside scan-result pass / approve): R2 `copy` quarantine
object → `app/<projectId>/<uuid>-<name>.citrs`, then register
`releaseFiles` from scanner-reported entries (no Worker re-read),
set `final_key`/`published`, `Cache-Control: no-store` responses as
today. Create-project flow happens at init (project row created
unverified-live with `publisher_scan_status='pending_scan'`,
`access='tester'` until promotion flips access back to the
init-requested value — tracked in a new `requested_access` column
or scan row field).

Presigning in-Worker: R2 bindings cannot presign; implement SigV4
presign (~120 lines) with Worker secrets
`R2_S3_ACCESS_KEY_ID` / `R2_S3_SECRET_ACCESS_KEY` (dashboard-minted,
Object Read/Write on `citrs-software` only — same token the scanner
workflow can reuse read-side, or a second write-scoped token).

## OIDC pinning fix

Today `verifyGitHubIdToken` pins `repository === citrs-app/publisher-cli`,
which locks out every third-party developer's own repo. Fix:

1. Verify signature/iss/aud/exp without repo pin.
2. Look up `github_oidc_links` by `sub` → stored `repository`/`repository_owner`.
3. Require `claims.repository === stored.repository` and
   `claims.repository_owner === stored.repository_owner`, plus
   consistency with `sub` (`repo:<owner>/<repo>:...` prefix).
4. `link-github` records both claims from the verified token.
   Existing links (none in prod yet) backfill by re-linking.

## Scanner upgrades (publisher-scan workflow)

Unpack before scanning, caps enforced (`timeout`, tmpfs size watch,
file-count cap): `7z` (p7zip), `bsdtar` (libarchive), `dmg2img`,
`rpm2cpio`, `xar` when available — best-effort per tool, logged.
Recursive depth ≤3. Then: YARA-X full + classic YARA lite +
publisher-cli scan over the extracted tree; `osslsigncode verify`
(apt) for PE; `rcodesign verify` (pinned GitHub release, sha256)
for Mach-O/DMG where installable, else signature-presence fallback
logged in detail. Scanner also validates `.citrs` package structure
(hashes/offsets) and reports `entries[]` for promotion (above) —
the Worker never buffers the package.

Caveat kept honest: dmg2img/xar coverage is partial by tool nature;
ununpackable containers stay raw-scanned and are reported as such
in `scan_detail` (still gated by the other engines).

## Trigger (cost: $0)

Keep the existing Worker → `repository_dispatch` trigger at commit
time. R2 Event Notifications → Queue is documented as an optional
redundant trigger, not required: dispatch-at-commit is simpler,
already built, and equally free. Explicitly rejected: Oracle/Fly/
Containers — new vendors/accounts for jobs GitHub Actions already
does free on this public repo.

## CLI uploader changes

1. `POST /init` (attestation hash + size + metadata) → presigned URL.
2. Stream file → R2 `PUT` with `Content-Length` +
   `x-amz-checksum-sha256` (base64 digest). No full-body buffering
   (today's multipart builds the whole artifact in memory — removed).
3. `POST /commit` with signed attestation → print publish_id +
   “pending_scan: live after server rescan passes”.
4. Fallback: init 404 (old server) → legacy multipart path.
5. 256 MiB publish cap lifts once init-flow is live (Worker no
   longer in the byte path); scanner-side caps still apply.

## Rollout order

1. Migration 034 (additive) → 2. Worker: init/commit/approve +
   OIDC pinning fix → 3. Scanner: unpack + entries reporting →
   4. CLI presigned uploader (+fallback) → 5. Flip
   `PUBLISHER_SCAN_MODE=quarantine` (now meaning: nothing live
   until promoted) → 6. Remove legacy endpoint next release.
