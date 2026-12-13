package cmd

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/zalando/go-keyring"
)

// OS keychain storage for the two long-lived secrets (deviceSign +
// Ed25519 seed). Backend: zalando/go-keyring (pure Go, CGO_ENABLED=0
// builds verified on darwin/linux/windows): macOS Keychain, Windows
// Credential Manager, Linux Secret Service (D-Bus).
//
// Behavior: keyring-first. loadConfig hydrates secret fields from the
// keyring when present; saveConfig moves secrets into the keyring and
// blanks them from config.json when the keyring write succeeds. On any
// keyring failure (headless Linux without D-Bus, CI sandboxes) secrets
// fall back to the 0600 config file with a one-time stderr warning.
// CITRS_KEYRING=off forces file storage silently (CI/tests).

const keyringService = "publishr"

// legacyKeyringService is the pre-rename service name; Get falls back
// to it so existing keychain entries survive the rename.
const legacyKeyringService = "publisher-cli"

const (
	secretAccountDeviceSign = "device_sign"
	secretAccountSignKey    = "signing_key_seed"
)

type secretStore interface {
	Get(account string) (string, error)
	Set(account, value string) error
	Delete(account string) error
}

type keyringStore struct{ service string }

func (s keyringStore) Get(account string) (string, error) {
	v, err := keyring.Get(s.service, account)
	if errors.Is(err, keyring.ErrNotFound) && s.service != legacyKeyringService {
		if legacy, lerr := keyring.Get(legacyKeyringService, account); lerr == nil && legacy != "" {
			return legacy, nil
		}
		return "", errSecretNotFound
	}
	if errors.Is(err, keyring.ErrNotFound) {
		return "", errSecretNotFound
	}
	return v, err
}

func (s keyringStore) Set(account, value string) error {
	if err := keyring.Set(s.service, account, value); err == nil {
		return nil
	}
	// macOS CLI-backed Set fails with duplicate-item (-25299) when the
	// entry already exists instead of updating it. Delete + retry once
	// so a re-login actually replaces the stored secret.
	_ = keyring.Delete(s.service, account)
	return keyring.Set(s.service, account, value)
}

func (s keyringStore) Delete(account string) error {
	err := keyring.Delete(s.service, account)
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return err
	}
	if s.service != legacyKeyringService {
		_ = keyring.Delete(legacyKeyringService, account)
	}
	return nil
}

var errSecretNotFound = errors.New("secret not found")

// failingStore always errors, forcing file fallback.
type failingStore struct{ reason string }

func (s failingStore) Get(account string) (string, error) { return "", errSecretNotFound }
func (s failingStore) Set(account, value string) error    { return fmt.Errorf("%s", s.reason) }
func (s failingStore) Delete(account string) error        { return nil }

func defaultSecretStore() secretStore {
	if os.Getenv("CITRS_KEYRING") == "off" {
		return failingStore{reason: "keyring disabled via CITRS_KEYRING=off"}
	}
	return keyringStore{service: keyringService}
}

var warnKeyringOnce sync.Once

func warnKeyringFallback(err error) {
	if os.Getenv("CITRS_KEYRING") == "off" {
		return
	}
	warnKeyringOnce.Do(func() {
		fmt.Fprintf(os.Stderr, "warning: OS keychain unavailable (%v); secrets stored in config file (0600). On Linux this usually means no Secret Service (gnome-keyring/kwallet) session.\n", err)
	})
}

// hydrateSecrets records keyring values as fallback candidates and
// fills secret fields from the keyring only when the file has none.
// File wins when both are present: the file is written only when the
// keyring was unavailable at save time, so a non-empty file value is
// the newer secret; a stale keyring entry must not shadow it (the
// store revokes superseded device signs on every new login).
func hydrateSecrets(cfg *storedConfig, store secretStore) {
	if v, err := store.Get(secretAccountDeviceSign); err == nil && v != "" {
		cfg.keyringDeviceSign = v
		if cfg.DeviceSign == "" {
			cfg.DeviceSign = v
		}
	}
	if v, err := store.Get(secretAccountSignKey); err == nil && v != "" {
		cfg.keyringSignKeyB64 = v
		if cfg.SignKeyB64 == "" {
			cfg.SignKeyB64 = v
		}
	}
}

// persistSecrets writes present secrets to the store. On full success
// it blanks the file-visible fields on cfg (callers marshal cfg to
// disk afterwards) and returns true. On any failure it leaves cfg
// untouched (file fallback) and returns false.
func persistSecrets(cfg *storedConfig, store secretStore) bool {
	wrote := false
	setVerified := func(account, value string) bool {
		if err := store.Set(account, value); err != nil {
			warnKeyringFallback(err)
			return false
		}
		// Read back: a Set that silently kept a stale value must not
		// blank the file copy. On mismatch, delete the bad entry so
		// hydration cannot resurrect it later.
		got, err := store.Get(account)
		if err != nil || got != value {
			_ = store.Delete(account)
			warnKeyringFallback(fmt.Errorf("keyring read-back mismatch for %s", account))
			return false
		}
		return true
	}
	if cfg.DeviceSign != "" {
		if !setVerified(secretAccountDeviceSign, cfg.DeviceSign) {
			return false
		}
		wrote = true
	}
	if cfg.SignKeyB64 != "" {
		if !setVerified(secretAccountSignKey, cfg.SignKeyB64) {
			return false
		}
		wrote = true
	}
	if wrote {
		cfg.DeviceSign = ""
		cfg.SignKeyB64 = ""
	}
	return true
}

func deleteStoredSecrets(store secretStore) {
	_ = store.Delete(secretAccountDeviceSign)
	_ = store.Delete(secretAccountSignKey)
}
