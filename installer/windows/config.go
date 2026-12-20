package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

func readConfig(path string) (map[string]any, []byte, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{}, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if !utf8.Valid(raw) || !json.Valid(raw) || dec.Decode(&doc) != nil || doc == nil {
		return nil, nil, errors.New("не удалось разобрать user_config.json, исходный файл сохранён")
	}
	return doc, raw, nil
}

func tempConfig(path string, raw []byte) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".neeo-config-*")
	if err != nil {
		return "", err
	}
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// Do not restart a service with an unrestored profile or SCM entry.
type rollbackError struct{ error }

func (e rollbackError) Unwrap() error { return e.error }

// A failed cleanup after the new service has reached Running must not
// trigger file rollback underneath the running service.
type configCleanupError struct{ error }

func (e configCleanupError) Unwrap() error { return e.error }

// Run only while the service is stopped. Keep the original until the new
// service has started, and never replace settings on read or decode errors.
func updateConfig(path string, edit func(map[string]any) error, start func() error) error {
	doc, original, err := readConfig(path)
	if err != nil {
		return err
	}
	if err = edit(doc); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := tempConfig(path, raw)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	var backup string
	if original != nil {
		backup, err = tempConfig(path, original)
		if err != nil {
			return err
		}
	}
	if err = os.Rename(tmp, path); err != nil {
		if backup != "" {
			os.Remove(backup)
		}
		return err
	}
	if err = start(); err != nil {
		var restore error
		if backup == "" {
			restore = os.Remove(path)
		} else {
			restore = os.Rename(backup, path)
		}
		if restore != nil {
			return rollbackError{fmt.Errorf("%w. Ошибка восстановления настроек (%s): %v", err, backup, restore)}
		}
		return err
	}
	if backup != "" {
		if err := os.Remove(backup); err != nil {
			return configCleanupError{err}
		}
	}
	return nil
}

func setDefaults(doc map[string]any) {
	defaults := map[string]any{
		"debug_mode": true, "auto_check_updates": true, "update_check_interval": "daily",
		"sub_refresh_hours": 24, "conf_refresh_hours": 24, "geo_refresh_hours": 24,
		"log_retention_days": 7, "default_ping_mode": "connect", "theme": "light",
		"clash_api_addr": "127.0.0.1:9090", "minimize_to_tray": true,
	}
	for k, v := range defaults {
		if _, ok := doc[k]; !ok {
			doc[k] = v
		}
	}
}

func applyRFPresets(doc map[string]any) error {
	var configs []any
	if v := doc["configs"]; v != nil {
		var ok bool
		if configs, ok = v.([]any); !ok {
			return errors.New("ошибка в списке наборов правил")
		}
	}
	seen := map[string]bool{}
	ids := map[string]bool{}
	for _, v := range configs {
		profile, ok := v.(map[string]any)
		if !ok {
			return errors.New("неверный набор правил")
		}
		src, _ := profile["source"].(string)
		id, _ := profile["id"].(string)
		seen[strings.TrimSpace(src)] = true
		ids[id] = true
	}
	for _, p := range []struct{ id, name, source string }{
		{"preset-ru-net", "RU-NET", presetConfRuNetURL},
		{"preset-ru-net-allvpn", "RU-NET allVPN", presetConfRuAllVPNURL},
	} {
		if !seen[p.source] && !ids[p.id] {
			configs = append(configs, map[string]any{"id": p.id, "name": p.name, "source": p.source})
		}
	}
	doc["configs"] = configs
	first := configs[0].(map[string]any)
	for k, v := range map[string]any{"active_config_id": first["id"], "routing_mode": "config", "country_mmdb_url": presetCountryMMDBURL, "asn_mmdb_url": presetASNMMDBURL} {
		if existing, ok := doc[k]; !ok || existing == nil || existing == "" {
			doc[k] = v
		}
	}
	setDefaults(doc)
	return nil
}

const (
	presetConfRuNetURL    = "https://codeberg.org/Neeo/RU-NET/raw/branch/main/RU-NET_Conf.conf"
	presetConfRuAllVPNURL = "https://codeberg.org/Neeo/RU-NET/raw/branch/main/RU-NET_Conf_allVPN.conf"
	presetCountryMMDBURL  = "https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-Country.mmdb"
	presetASNMMDBURL      = "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/GeoLite2-ASN.mmdb"
)

type installPreferences struct {
	AutoStart      bool `json:"auto_start"`
	MinimizeToTray bool `json:"minimize_to_tray"`
}

func savedPreferences(doc map[string]any) installPreferences {
	auto, exists := doc["auto_start"].(bool)
	tray, present := doc["minimize_to_tray"].(bool)
	return installPreferences{AutoStart: !exists || auto, MinimizeToTray: !present || tray}
}
