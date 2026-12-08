package ruleset

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/oschwald/maxminddb-golang"
)

type mmdbCountryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	RegisteredCountry struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"registered_country"`
}

// RefreshMMDB downloads a GeoLite2 MMDB file (e.g. Country.mmdb) with direct/VPN fallback
// and atomically saves it to localPath.
func (c *CacheManager) RefreshMMDB(rawURL string, localPath string, preferVPN bool) (usedVPN bool, err error) {
	if err := os.MkdirAll(filepath.Dir(localPath), 0o755); err != nil {
		return false, fmt.Errorf("mkdir mmdb dir: %w", err)
	}
	data, usedVPN, err := c.fetchWithFallback(rawURL, preferVPN)
	if err != nil {
		return usedVPN, err
	}

	// Validate the downloaded MMDB before atomically replacing any existing file.
	db, err := maxminddb.FromBytes(data)
	if err != nil {
		return usedVPN, fmt.Errorf("invalid mmdb from %s: %w", rawURL, err)
	}
	_ = db.Close()

	if err := atomicWriteFile(localPath, data, 0o644); err != nil {
		return usedVPN, err
	}
	return usedVPN, nil
}

// ExtractCountriesFromMMDB reads a MaxMind Country.mmdb file and writes sing-box v3
// JSON rule-sets for each requested ISO country code (e.g. ["RU"]).
// Returns map[UPPERCASE_ISO]localJSONPath.
func ExtractCountriesFromMMDB(mmdbPath string, countryCodes []string, outDir string) (map[string]string, error) {
	if len(countryCodes) == 0 {
		return map[string]string{}, nil
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir geoip outDir: %w", err)
	}

	wanted := make(map[string]bool, len(countryCodes))
	buckets := make(map[string][]string, len(countryCodes))
	for _, cc := range countryCodes {
		norm := strings.ToUpper(strings.TrimSpace(cc))
		if norm != "" {
			wanted[norm] = true
		}
	}

	db, err := maxminddb.Open(mmdbPath)
	if err != nil {
		return nil, fmt.Errorf("open mmdb %s: %w", mmdbPath, err)
	}
	defer db.Close()

	networks := db.Networks(maxminddb.SkipAliasedNetworks)
	for networks.Next() {
		var rec mmdbCountryRecord
		subnet, err := networks.Network(&rec)
		if err != nil {
			return nil, fmt.Errorf("read mmdb network: %w", err)
		}
		iso := strings.ToUpper(strings.TrimSpace(rec.Country.ISOCode))
		if iso == "" {
			iso = strings.ToUpper(strings.TrimSpace(rec.RegisteredCountry.ISOCode))
		}
		if wanted[iso] {
			buckets[iso] = append(buckets[iso], subnet.String())
		}
	}
	if err := networks.Err(); err != nil {
		return nil, fmt.Errorf("iterate mmdb networks: %w", err)
	}

	result := make(map[string]string, len(wanted))
	for cc := range wanted {
		cidrs := buckets[cc]
		rs := &SingBoxRuleSet{Version: 3}
		if len(cidrs) > 0 {
			rs.Rules = []SingBoxHeadlessRule{{IPCIDR: cidrs}}
		}
		encoded, err := json.Marshal(rs)
		if err != nil {
			return nil, err
		}
		target := filepath.Join(outDir, "geoip_"+strings.ToLower(cc)+".json")
		if err := atomicWriteFile(target, encoded, 0o644); err != nil {
			return nil, err
		}
		result[cc] = target
	}
	return result, nil
}

type mmdbASNRecord struct {
	AutonomousSystemNumber uint `maxminddb:"autonomous_system_number"`
}

// ExtractASNsFromMMDB reads a MaxMind Country-asn.mmdb / GeoLite2-ASN.mmdb file and writes
// sing-box v3 JSON rule-sets for each requested ASN (e.g. ["13335", "AS15169"]).
func ExtractASNsFromMMDB(mmdbPath string, asns []string, outDir string) (map[string]string, error) {
	if len(asns) == 0 {
		return map[string]string{}, nil
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir asn outDir: %w", err)
	}

	wanted := make(map[string]bool, len(asns))
	buckets := make(map[string][]string, len(asns))
	for _, raw := range asns {
		norm := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(raw)), "AS")
		if norm != "" {
			wanted[norm] = true
		}
	}

	db, err := maxminddb.Open(mmdbPath)
	if err != nil {
		return nil, fmt.Errorf("open asn mmdb %s: %w", mmdbPath, err)
	}
	defer db.Close()

	networks := db.Networks(maxminddb.SkipAliasedNetworks)
	for networks.Next() {
		var rec mmdbASNRecord
		subnet, err := networks.Network(&rec)
		if err != nil {
			return nil, fmt.Errorf("read asn mmdb network: %w", err)
		}
		if rec.AutonomousSystemNumber == 0 {
			continue
		}
		key := fmt.Sprintf("%d", rec.AutonomousSystemNumber)
		if wanted[key] {
			buckets[key] = append(buckets[key], subnet.String())
		}
	}
	if err := networks.Err(); err != nil {
		return nil, fmt.Errorf("iterate asn mmdb networks: %w", err)
	}

	result := make(map[string]string, len(wanted))
	for asn := range wanted {
		cidrs := buckets[asn]
		rs := &SingBoxRuleSet{Version: 3}
		if len(cidrs) > 0 {
			rs.Rules = []SingBoxHeadlessRule{{IPCIDR: cidrs}}
		}
		encoded, err := json.Marshal(rs)
		if err != nil {
			return nil, err
		}
		target := filepath.Join(outDir, "asn_"+asn+".json")
		if err := atomicWriteFile(target, encoded, 0o644); err != nil {
			return nil, err
		}
		result[asn] = target
	}
	return result, nil
}
