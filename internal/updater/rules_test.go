package updater

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"
)

func shaHex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func bundledFS() fstest.MapFS {
	return fstest.MapFS{
		"rules/malware-lite.yar":  {Data: []byte("rule R { meta: description = \"x\" strings: $a = \"hi\" ascii condition: any of them }")},
		"rules/malware-full.yar":  {Data: []byte("rule FullR { meta: description = \"full\" strings: $a = \"hi\" ascii condition: any of them }")},
		"rules/store_policy.json": {Data: []byte(`{"version":1,"unsigned_severity":"warning"}`)},
	}
}

const remoteRules = "rule RemoteRule { meta: description = \"remote\" severity = \"error\" strings: $a = \"evil\" ascii condition: any of them }"

const remoteFullRules = "rule RemoteFullRule { meta: description = \"remote full\" severity = \"error\" strings: $a = \"evilfull\" ascii condition: any of them }"

func useTestSigningKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old := RulesSigningPubKeyB64
	RulesSigningPubKeyB64 = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { RulesSigningPubKeyB64 = old })
	return priv
}

func signTestManifest(t *testing.T, priv ed25519.PrivateKey, m Manifest) Manifest {
	t.Helper()
	m.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, ManifestPayload(m)))
	return m
}

func TestResolveRemoteWithHashCheck(t *testing.T) {
	priv := useTestSigningKey(t)
	policy := []byte(`{"version":2,"unsigned_severity":"error"}`)
	manifest := signTestManifest(t, priv, Manifest{Version: "v9", RulesSHA256: shaHex([]byte(remoteRules)), RulesFullSHA256: shaHex([]byte(remoteFullRules)), PolicySHA256: shaHex(policy)})
	manBytes, _ := json.Marshal(manifest)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rules-manifest.json":
			w.Write(manBytes)
		case "/malware-lite.yar":
			w.Write([]byte(remoteRules))
		case "/malware-full.yar":
			w.Write([]byte(remoteFullRules))
		case "/store_policy.json":
			w.Write(policy)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("CITRS_RULES_URL", srv.URL)
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	res, err := Resolve(false, bundledFS(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != "remote:fetch" || res.RulesVersion != "v9" {
		t.Fatalf("source/version = %s/%s", res.Source, res.RulesVersion)
	}
	if res.RulesFullSHA256 != shaHex([]byte(remoteFullRules)) {
		t.Fatalf("full rules hash = %s", res.RulesFullSHA256)
	}
	if res.Policy.Version != 2 {
		t.Fatalf("policy version = %d", res.Policy.Version)
	}
	names := res.Engine.RuleNames()
	if len(names) != 1 || names[0] != "RemoteRule" {
		t.Fatalf("rules = %v", names)
	}
}

func TestResolveHashMismatchFallsBack(t *testing.T) {
	manifest := Manifest{Version: "v9", RulesSHA256: shaHex([]byte("different")), PolicySHA256: shaHex([]byte("{}"))}
	manBytes, _ := json.Marshal(manifest)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rules-manifest.json":
			w.Write(manBytes)
		case "/malware-lite.yar":
			w.Write([]byte(remoteRules))
		default:
			w.Write([]byte(`{"version":1}`))
		}
	}))
	defer srv.Close()
	t.Setenv("CITRS_RULES_URL", srv.URL)
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	res, err := Resolve(false, bundledFS(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != "bundled" {
		t.Fatalf("expected bundled fallback, got %s", res.Source)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("expected fallback warning")
	}
}

func TestResolveOfflineUsesBundled(t *testing.T) {
	res, err := Resolve(true, bundledFS(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != "bundled" {
		t.Fatalf("source = %s", res.Source)
	}
	_ = os.Args
	_ = filepath.Join
}
