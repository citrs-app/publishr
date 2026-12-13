#!/usr/bin/env python3
"""One-shot operator setup for the publisher rescan pipeline.

Prompts (hidden input) for the two credentials that cannot be created
via API with the existing tokens, then wires everything:

1. GitHub fine-grained PAT (create in browser first: Settings >
   Developer settings > Fine-grained tokens, repo
   citrs-app/publishr, Actions: Read and write)
   -> Worker secret GH_SCAN_DISPATCH_TOKEN (citrs Worker)
2. R2 S3 credentials for bucket citrs-software, Object Read only
   (Cloudflare dashboard > R2 > Manage API tokens; the API token in
   citrs/.env.local cannot mint R2 tokens — routes return 404)
   -> repo secrets R2_ACCOUNT_ID / R2_ACCESS_KEY_ID /
      R2_SECRET_ACCESS_KEY on citrs-app/publishr
3. PUBLISHER_SCAN_MODE audit -> quarantine in citrs/wrangler.toml
   (takes effect on next Worker deploy; do not deploy before this
   script has run, or pending scans block downloads forever)

Values are never printed and never passed on argv. Existing
ADMIN_API_KEY / PUBLISHER_ADMIN_API_KEY are not touched (owner copy
in ~/.config/citrs/admin-api-key).
"""
import getpass
import json
import os
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request

ENV_LOCAL = pathlib.Path(
    os.environ.get("CITRS_ENV_LOCAL", "/Users/adamino/citrs/.env.local")
)
CITRS_DIR = ENV_LOCAL.parent


def load_env(path: pathlib.Path) -> dict:
    env = {}
    for line in path.read_text().splitlines():
        m = re.match(r"^([A-Z_]+)=(.*)$", line.strip())
        if m:
            env[m.group(1)] = m.group(2).strip().strip('"')
    return env


def prompt_hidden(label: str, env_name: str, required: bool = True) -> str:
    preset = os.environ.get(env_name, "")
    if preset:
        return preset
    value = getpass.getpass(f"{label}: ")
    if required and len(value) < 10:
        raise SystemExit(f"error: {label} looks empty/too short; aborting")
    return value


def cf_put_worker_secret(token: str, account: str, name: str, value: str) -> bool:
    body = json.dumps({"name": name, "type": "secret_text", "text": value}).encode()
    req = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/accounts/{account}"
        f"/workers/scripts/citrs/secrets",
        data=body,
        method="PUT",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            ok = json.load(r).get("success") is True
    except urllib.error.HTTPError as e:
        print(f"  worker secret {name}: HTTP {e.code}")
        ok = False
    print(f"  worker secret {name}: {'OK' if ok else 'FAILED'}")
    return ok


def gh_secret(name: str, value: str) -> bool:
    gh_token = subprocess.run(
        [
            "bash",
            "-c",
            "printf 'protocol=https\\nhost=github.com\\n\\n' | git credential fill"
            " | sed -n 's/^password=//p'",
        ],
        capture_output=True,
        text=True,
    ).stdout.strip()
    r = subprocess.run(
        ["gh", "secret", "set", name, "--repo", "citrs-app/publishr"],
        input=value,
        capture_output=True,
        text=True,
        env={**os.environ, "GH_TOKEN": gh_token},
    )
    print(f"  repo secret {name}: rc={r.returncode}")
    return r.returncode == 0


def main() -> int:
    if not ENV_LOCAL.exists():
        print(f"env file not found: {ENV_LOCAL} (set CITRS_ENV_LOCAL)", file=sys.stderr)
        return 1
    env = load_env(ENV_LOCAL)
    token = env.get("CLOUDFLARE_API_TOKEN", "")
    account = env.get("CLOUDFLARE_ACCOUNT_ID", "")
    if not token or not account:
        print("CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID missing in env file", file=sys.stderr)
        return 1

    dispatch = prompt_hidden(
        "GitHub dispatch PAT (Actions Read+Write on citrs-app/publishr)",
        "PSET_DISPATCH_TOKEN",
    )
    r2_key_id = prompt_hidden(
        "R2 access key id (citrs-software, Object Read/Write)", "PSET_R2_ACCESS_KEY_ID"
    )
    r2_secret = prompt_hidden("R2 secret access key", "PSET_R2_SECRET_ACCESS_KEY")

    ok = cf_put_worker_secret(token, account, "GH_SCAN_DISPATCH_TOKEN", dispatch)
    # Same R2 credentials double as the Worker's presign signer
    # (init endpoint mints PUT URLs with R2_S3_* secrets).
    ok &= cf_put_worker_secret(token, account, "R2_S3_ACCESS_KEY_ID", r2_key_id)
    ok &= cf_put_worker_secret(token, account, "R2_S3_SECRET_ACCESS_KEY", r2_secret)
    ok &= gh_secret("R2_ACCOUNT_ID", account)
    ok &= gh_secret("R2_ACCESS_KEY_ID", r2_key_id)
    ok &= gh_secret("R2_SECRET_ACCESS_KEY", r2_secret)
    print("secrets:", "ALL OK" if ok else "FAILURES ABOVE - fix and re-run (idempotent)")

    # Optional but recommended: GitHub App installation-token dispatch
    # (robust alternative to the PAT above; no expiry, scoped by the
    # installation). Create the App in the citrs-app org (Developer
    # settings -> GitHub Apps, Actions: Read+write, Metadata: read),
    # install it on publishr only, download the private key (.pem).
    app_id = input("GitHub App ID (Enter to skip): ").strip()
    if app_id:
        installation_id = input("GitHub App installation ID: ").strip()
        pem_path = input("Path to App private key .pem file: ").strip()
        try:
            pem = pathlib.Path(pem_path).expanduser().read_text()
        except OSError as exc:
            print(f"  could not read PEM file: {exc}")
            pem = ""
        if installation_id and pem:
            ok &= cf_put_worker_secret(token, account, "GH_APP_ID", app_id)
            ok &= cf_put_worker_secret(token, account, "GH_APP_INSTALLATION_ID", installation_id)
            ok &= cf_put_worker_secret(token, account, "GH_APP_PRIVATE_KEY_PEM", pem)
            print("GitHub App dispatch secrets set (Worker prefers App over PAT).")

    wrangler = CITRS_DIR / "wrangler.toml"
    text = wrangler.read_text()
    if 'PUBLISHER_SCAN_MODE = "audit"' in text:
        wrangler.write_text(text.replace(
            'PUBLISHER_SCAN_MODE = "audit"', 'PUBLISHER_SCAN_MODE = "quarantine"'
        ))
        print("wrangler.toml: PUBLISHER_SCAN_MODE -> quarantine (applies on next deploy)")
    else:
        print("wrangler.toml: scan mode already non-audit; left unchanged")

    print("Done. Remaining: deploy the citrs Worker (code + quarantine var),")
    print("then publish once and watch: gh run list --repo citrs-app/publishr")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
