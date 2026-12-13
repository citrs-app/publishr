package cmd

import (
	"errors"
	"testing"
)

type fakeStore struct {
	m               map[string]string
	fail            bool
	corruptReadback bool
}

func (f *fakeStore) Get(account string) (string, error) {
	if f.corruptReadback {
		return "corrupted-value", nil
	}
	if v, ok := f.m[account]; ok {
		return v, nil
	}
	return "", errSecretNotFound
}

func (f *fakeStore) Set(account, value string) error {
	if f.fail {
		return errors.New("keyring unavailable")
	}
	f.m[account] = value
	return nil
}

func (f *fakeStore) Delete(account string) error {
	delete(f.m, account)
	return nil
}

func TestHydrateSecretsFromKeyring(t *testing.T) {
	store := &fakeStore{m: map[string]string{
		secretAccountDeviceSign: "devsign-keyring",
		secretAccountSignKey:    "seed-keyring",
	}}
	// File values win when both present (file is only written when the
	// keyring failed at save time, so it is the newer secret); keyring
	// values are retained as fallback candidates.
	cfg := &storedConfig{DeviceSign: "devsign-file", SignKeyB64: "seed-file"}
	hydrateSecrets(cfg, store)
	if cfg.DeviceSign != "devsign-file" || cfg.SignKeyB64 != "seed-file" {
		t.Fatalf("hydrate must prefer file values: %+v", cfg)
	}
	if cfg.keyringDeviceSign != "devsign-keyring" || cfg.keyringSignKeyB64 != "seed-keyring" {
		t.Fatalf("hydrate must record keyring fallback candidates: %+v", cfg)
	}
	// Empty file fields are filled from the keyring.
	empty := &storedConfig{}
	hydrateSecrets(empty, store)
	if empty.DeviceSign != "devsign-keyring" || empty.SignKeyB64 != "seed-keyring" {
		t.Fatalf("hydrate must fill empty fields from keyring: %+v", empty)
	}
}

func TestPersistSecretsMovesToKeyringAndBlanksFile(t *testing.T) {
	store := &fakeStore{m: map[string]string{}}
	cfg := &storedConfig{DeviceSign: "devsign", SignKeyB64: "seed", PublicKeyB64: "pub"}
	if !persistSecrets(cfg, store) {
		t.Fatal("persist should succeed with working store")
	}
	if cfg.DeviceSign != "" || cfg.SignKeyB64 != "" {
		t.Fatalf("file fields not blanked after keyring persist: %+v", cfg)
	}
	if cfg.PublicKeyB64 != "pub" {
		t.Fatalf("public key must stay in file config: %+v", cfg)
	}
	if store.m[secretAccountDeviceSign] != "devsign" || store.m[secretAccountSignKey] != "seed" {
		t.Fatalf("store missing secrets: %v", store.m)
	}
}

func TestPersistSecretsFallbackKeepsFileValues(t *testing.T) {
	store := &fakeStore{m: map[string]string{}, fail: true}
	cfg := &storedConfig{DeviceSign: "devsign", SignKeyB64: "seed"}
	if persistSecrets(cfg, store) {
		t.Fatal("persist must report failure with failing store")
	}
	if cfg.DeviceSign != "devsign" || cfg.SignKeyB64 != "seed" {
		t.Fatalf("fallback must keep file values intact: %+v", cfg)
	}
}

func TestDeleteStoredSecrets(t *testing.T) {
	store := &fakeStore{m: map[string]string{
		secretAccountDeviceSign: "x",
		secretAccountSignKey:    "y",
	}}
	deleteStoredSecrets(store)
	if len(store.m) != 0 {
		t.Fatalf("secrets not deleted: %v", store.m)
	}
}

func TestPersistSecretsReadbackMismatchFallsBack(t *testing.T) {
	store := &fakeStore{m: map[string]string{}, corruptReadback: true}
	cfg := &storedConfig{DeviceSign: "devsign", SignKeyB64: "seed"}
	if persistSecrets(cfg, store) {
		t.Fatal("read-back mismatch must fall back to file storage")
	}
	if cfg.DeviceSign != "devsign" || cfg.SignKeyB64 != "seed" {
		t.Fatalf("file values must survive mismatch: %+v", cfg)
	}
	if _, ok := store.m[secretAccountDeviceSign]; ok {
		t.Fatalf("bad keyring entry must be deleted, store=%v", store.m)
	}
}
