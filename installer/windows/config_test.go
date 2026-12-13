package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPreserveSettings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "user_config.json")
	ok := func() error { return nil }
	for _, raw := range []string{"", "null", "{}{}", "{", "[]", `{"configs":"bad"}`} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if err := updateConfig(path, applyRFPresets, ok); err == nil {
			t.Fatal("invalid configuration accepted")
		}
		data, _ := os.ReadFile(path)
		if string(data) != raw {
			t.Fatal("corrupt file overwritten")
		}
	}
	original := []byte(`{"active_config_id":"my","configs":[{"id":"my","source":"custom"}],"country_mmdb_url":"existing","routing_mode":"direct","next":9007199254740993,"subscription_urls":["saved"]}`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	err := updateConfig(path, applyRFPresets, func() error { return errors.New("failed to start") })
	got, _ := os.ReadFile(path)
	if err == nil || !bytes.Equal(got, original) {
		t.Fatal("rollback failed")
	}
	for range 2 {
		if err := updateConfig(path, applyRFPresets, ok); err != nil {
			t.Fatal(err)
		}
	}
	doc, data, err := readConfig(path)
	if err != nil || len(doc["configs"].([]any)) != 3 || doc["country_mmdb_url"] != "existing" || doc["active_config_id"] != "my" || doc["routing_mode"] != "direct" || !bytes.Contains(data, []byte("9007199254740993")) || !bytes.Contains(data, []byte("saved")) {
		t.Fatal("settings lost")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatal("leftover temp or backup")
	}
}
func TestNewAndUnreadableConfig(t *testing.T) {
	dir := t.TempDir()
	if updateConfig(dir, applyRFPresets, func() error { return nil }) == nil {
		t.Fatal("ignored read error")
	}
	path := filepath.Join(dir, "user_config.json")
	if err := updateConfig(path, applyRFPresets, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	doc, _, _ := readConfig(path)
	if doc["active_config_id"] != "preset-ru-net" || doc["asn_mmdb_url"] != presetASNMMDBURL {
		t.Fatal("presets")
	}
}

func TestSavedPreferences(t *testing.T) {
	if savedPreferences(nil) != (installPreferences{true, true}) {
		t.Fatal("new install defaults")
	}
	if savedPreferences(map[string]any{"auto_start": false, "minimize_to_tray": false}) != (installPreferences{}) {
		t.Fatal("saved preferences lost")
	}
}
