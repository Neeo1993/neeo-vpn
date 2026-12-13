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
		return usedVPN, fmt.Errorf("повреждённая база MMDB: %w", err)
	}
	kind := strings.ToLower(db.Metadata.DatabaseType)
	_ = db.Close()
	if strings.HasSuffix(localPath, "-asn.mmdb") && !strings.Contains(kind, "asn") {
		return usedVPN, fmt.Errorf("вместо базы ASN получена %s, укажите GeoLite2-ASN в настройках", kind)
	}
	if strings.HasSuffix(localPath, "Country.mmdb") && strings.Contains(kind, "asn") {
		return usedVPN, fmt.Errorf("вместо базы стран получена ASN")
	}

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
		norm, ok := sanitizeCountryCode(cc)
		if ok {
			wanted[norm] = true
		}
	}
	if len(wanted) == 0 {
		return map[string]string{}, nil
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

	absOutDir, err := filepath.Abs(outDir)
	if err != nil {
		return nil, err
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
		target, err := safeJoinFilename(absOutDir, "geoip_"+strings.ToLower(cc)+".json")
		if err != nil {
			return nil, err
		}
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
		norm, ok := sanitizeASN(raw)
		if ok {
			wanted[norm] = true
		}
	}
	if len(wanted) == 0 {
		return map[string]string{}, nil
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

	absOutDir, err := filepath.Abs(outDir)
	if err != nil {
		return nil, err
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
		target, err := safeJoinFilename(absOutDir, "asn_"+asn+".json")
		if err != nil {
			return nil, err
		}
		if err := atomicWriteFile(target, encoded, 0o644); err != nil {
			return nil, err
		}
		result[asn] = target
	}
	return result, nil
}

// sanitizeCountryCode validates GEOIP country codes (strictly 2 ASCII letters or known safe aliases)
// to prevent path traversal when constructing cache filenames (H08).
func sanitizeCountryCode(raw string) (string, bool) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "PRIVATE" || s == "LAN" {
		return s, true
	}
	if len(s) != 2 {
		return "", false
	}
	if s[0] < 'A' || s[0] > 'Z' || s[1] < 'A' || s[1] > 'Z' {
		return "", false
	}
	return s, true
}

// sanitizeASN validates IP-ASN values (strictly numeric after optional "AS" prefix) to prevent path traversal (H08).
func sanitizeASN(raw string) (string, bool) {
	s := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(raw)), "AS")
	if len(s) == 0 || len(s) > 10 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return "", false
		}
	}
	return s, true
}

func safeJoinFilename(absOutDir, filename string) (string, error) {
	if strings.ContainsAny(filename, `/\`) || strings.Contains(filename, "..") || filepath.Base(filename) != filename {
		return "", fmt.Errorf("invalid cache filename: %q", filename)
	}
	target := filepath.Join(absOutDir, filename)
	rel, err := filepath.Rel(absOutDir, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("cache path escapes output directory: %q", target)
	}
	return target, nil
}
