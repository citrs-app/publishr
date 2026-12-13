#!/bin/sh
# One-shot operator setup for the publisher rescan pipeline.
#
# Prompts (hidden input) for the only two credentials that cannot be
# created via API with the existing tokens, then wires everything:
#   1. GitHub fine-grained PAT (create in Helium/browser first:
#      Settings > Developer settings > Fine-grained tokens,
#      repo citrs-app/publisher-cli, Actions: Read and write)
#      -> Worker secret GH_SCAN_DISPATCH_TOKEN
#   2. R2 S3 credentials for bucket citrs-software, Object Read only
#      (Cloudflare dashboard > R2 > Manage API tokens; the API token
#      in citrs/.env.local cannot mint R2 tokens — route returns 404)
#      -> repo secrets R2_ACCOUNT_ID / R2_ACCESS_KEY_ID / R2_SECRET_ACCESS_KEY
#   3. PUBLISHER_SCAN_MODE audit -> quarantine in citrs/wrangler.toml
#      (takes effect on next Worker deploy; do not deploy before this
#      script has run, or pending scans block downloads forever)
#
# Values are passed via environment to python3/gh stdin — never argv,
# never echoed. Existing ADMIN_API_KEY / PUBLISHER_ADMIN_API_KEY are
# not touched (rotated separately; owner copy in
# ~/.config/citrs/admin-api-key).
set -eu

ENV_LOCAL="${CITRS_ENV_LOCAL:-/Users/adamino/citrs/.env.local}"
CITRS_DIR="$(dirname "$ENV_LOCAL")"

if [ ! -f "$ENV_LOCAL" ]; then
  echo "env file not found: $ENV_LOCAL (set CITRS_ENV_LOCAL)" >&2
  exit 1
fi

prompt_secret() {
  # $1=label $2=env-name-to-export
  eval "_cur=\${$2:-}"
  if [ -z "$_cur" ]; then
    printf '%s: ' "$1"
    stty -echo 2>/dev/null || true
    IFS= read -r _val || true
    stty echo 2>/dev/null || true
    printf '\n'
    eval "$2=\$_val"
  fi
  eval "export $2"
  eval "_len=\${#$2}"
  if [ "$_len" -lt 10 ]; then
    echo "error: $1 looks empty/too short; aborting" >&2
    exit 1
  fi
}

prompt_secret "GitHub dispatch PAT (Actions RW on citrs-app/publisher-cli)" PSET_DISPATCH_TOKEN
prompt_secret "R2 access key id (citrs-software, Object Read)" PSET_R2_ACCESS_KEY_ID
prompt_secret "R2 secret access key" PSET_R2_SECRET_ACCESS_KEY
export CITRS_ENV_LOCAL="$ENV_LOCAL"

python3 - <<'PYEOF'
import json, os, pathlib, re, subprocess, urllib.request, urllib.error

env_local = pathlib.Path(os.environ["CITRS_ENV_LOCAL"])
env = {}
for line in env_local.read_text().splitlines():
    m = re.match(r"^([A-Z_]+)=(.*)$", line.strip())
    if m:
        env[m.group(1)] = m.group(2).strip().strip('"')
tok = env["CLOUDFLARE_API_TOKEN"]
acct = env["CLOUDFLARE_ACCOUNT_ID"]

def cf_put_secret(name, value):
    body = json.dumps({"name": name, "type": "secret_text", "text": value}).encode()
    req = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/accounts/{acct}/workers/scripts/citrs/secrets",
        data=body, method="PUT",
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            ok = json.load(r).get("success") is True
    except urllib.error.HTTPError as e:
        ok = False
        print(f"  worker secret {name}: HTTP {e.code}")
    print(f"  worker secret {name}: {'OK' if ok else 'FAILED'}")
    return ok

def gh_secret(name, value):
    gh_token = subprocess.run(
        ["bash", "-c", "printf 'protocol=https\\nhost=github.com\\n\\n' | git credential fill | sed -n 's/^password=//p'"],
        capture_output=True, text=True,
    ).stdout.strip()
    r = subprocess.run(
        ["gh", "secret", "set", name, "--repo", "citrs-app/publisher-cli"],
        input=value, capture_output=True, text=True,
        env={**os.environ, "GH_TOKEN": gh_token},
    )
    print(f"  repo secret {name}: rc={r.returncode}")
    return r.returncode == 0

ok = True
ok &= cf_put_secret("GH_SCAN_DISPATCH_TOKEN", os.environ["PSET_DISPATCH_TOKEN"])
ok &= gh_secret("R2_ACCOUNT_ID", acct)
ok &= gh_secret("R2_ACCESS_KEY_ID", os.environ["PSET_R2_ACCESS_KEY_ID"])
ok &= gh_secret("R2_SECRET_ACCESS_KEY", os.environ["PSET_R2_SECRET_ACCESS_KEY"])
print("secrets:", "ALL OK" if ok else "FAILURES ABOVE — fix and re-run (idempotent)")
PYEOF

# Flip scan mode in wrangler.toml (effective on next deploy).
WRANGLER="$CITRS_DIR/wrangler.toml"
if grep -q 'PUBLISHER_SCAN_MODE = "audit"' "$WRANGLER"; then
  python3 - "$WRANGLER" <<'PYEOF'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace('PUBLISHER_SCAN_MODE = "audit"', 'PUBLISHER_SCAN_MODE = "quarantine"'))
print("wrangler.toml: PUBLISHER_SCAN_MODE -> quarantine (applies on next deploy)")
PYEOF
else
  echo "wrangler.toml: scan mode already non-audit; left unchanged"
fi

echo "Done. Remaining: deploy the citrs Worker (code + quarantine var),"
echo "then publish once and watch: gh run list --repo citrs-app/publisher-cli"
