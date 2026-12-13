package ruleset

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// SingBoxHeadlessRule matches sing-box 1.12+ rule-set source format (version 3).
type SingBoxHeadlessRule struct {
	Domain        []string `json:"domain,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainKeyword []string `json:"domain_keyword,omitempty"`
	IPCIDR        []string `json:"ip_cidr,omitempty"`
}

// SingBoxRuleSet is the JSON source format accepted natively by sing-box 1.12+
// (and compilable to binary .srs).
type SingBoxRuleSet struct {
	Version int                   `json:"version"`
	Rules   []SingBoxHeadlessRule `json:"rules"`
}

// Stats summarizes parsed entries inside a RULE-SET.
type Stats struct {
	Domains        int
	DomainSuffixes int
	DomainKeywords int
	IPCIDRs        int
	Skipped        int
	Unsupported    int
	ASNs           []string
	FirstSkipped   int
}

// Total returns total valid entries.
func (s Stats) Total() int {
	return s.Domains + s.DomainSuffixes + s.DomainKeywords + s.IPCIDRs + len(s.ASNs)
}

// ParseRuleSet converts heterogeneous remote lists into a sing-box rule-set:
//   - Shadowrocket / Surge .list (DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, IP-CIDR, IP-CIDR6)
//   - Clash YAML payload lines (- 'DOMAIN-SUFFIX,foo.com', - '+.foo.com', - '1.2.3.0/24')
//   - Plain IP/CIDR files (e.g. zapret ipset-all.txt.backup)
//   - Plain domain lists (example.com, .example.com, *.example.com)
func ParseRuleSet(raw string) (*SingBoxRuleSet, Stats) {
	raw = strings.TrimPrefix(raw, "\uFEFF")
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")

	var (
		rule        SingBoxHeadlessRule
		stats       Stats
		seenDomain  = map[string]bool{}
		seenSuffix  = map[string]bool{}
		seenKeyword = map[string]bool{}
		seenIPCIDR  = map[string]bool{}
		seenASN     = map[string]bool{}
	)

	addDomain := func(v string) {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" || strings.ContainsAny(v, " \t/<>:") {
			stats.Skipped++
			return
		}
		if seenDomain[v] {
			return
		}
		seenDomain[v] = true
		rule.Domain = append(rule.Domain, v)
		stats.Domains++
	}
	addSuffix := func(v string) {
		v = strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(v), "*."), "."))
		if v == "" || strings.ContainsAny(v, " \t/<>:") {
			stats.Skipped++
			return
		}
		if seenSuffix[v] {
			return
		}
		seenSuffix[v] = true
		rule.DomainSuffix = append(rule.DomainSuffix, v)
		stats.DomainSuffixes++
	}
	addKeyword := func(v string) {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" || seenKeyword[v] {
			return
		}
		seenKeyword[v] = true
		rule.DomainKeyword = append(rule.DomainKeyword, v)
		stats.DomainKeywords++
	}
	addCIDR := func(v string) {
		v = strings.TrimSpace(v)
		if pfx, err := netip.ParsePrefix(v); err == nil {
			norm := pfx.Masked().String()
			if !seenIPCIDR[norm] {
				seenIPCIDR[norm] = true
				rule.IPCIDR = append(rule.IPCIDR, norm)
				stats.IPCIDRs++
			}
			return
		}
		if addr, err := netip.ParseAddr(v); err == nil {
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			norm := netip.PrefixFrom(addr, bits).String()
			if !seenIPCIDR[norm] {
				seenIPCIDR[norm] = true
				rule.IPCIDR = append(rule.IPCIDR, norm)
				stats.IPCIDRs++
			}
			return
		}
		stats.Skipped++
	}

	for index, line := range strings.Split(raw, "\n") {
		if stats.Skipped == 0 {
			stats.FirstSkipped = index + 1
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.EqualFold(line, "payload:") {
			continue
		}

		// Handle Clash YAML list items: "- 'DOMAIN-SUFFIX,example.com'" or "- +.example.com"
		if strings.HasPrefix(line, "-") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "-"))
			line = strings.Trim(line, `"'`)
		}

		// Strip trailing inline comment
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}

		if strings.Contains(line, ",") {
			parts := strings.Split(line, ",")
			kind := strings.ToUpper(strings.TrimSpace(parts[0]))
			if len(parts) < 2 {
				stats.Skipped++
				continue
			}
			val := strings.TrimSpace(parts[1])
			if val == "" || strings.ContainsAny(val, "<>\t\x00") {
				stats.Skipped++
				continue
			}
			switch kind {
			case "DOMAIN":
				addDomain(val)
			case "DOMAIN-SUFFIX", "HOST-SUFFIX":
				addSuffix(val)
			case "DOMAIN-KEYWORD", "HOST-KEYWORD":
				addKeyword(val)
			case "IP-ASN":
				num, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(val), "AS"), 10, 32)
				if err != nil || num == 0 {
					stats.Skipped++
					continue
				}
				asnStr := strconv.FormatUint(num, 10)
				if !seenASN[asnStr] {
					seenASN[asnStr] = true
					stats.ASNs = append(stats.ASNs, asnStr)
				}
			case "IP-CIDR", "IP-CIDR6":
				addCIDR(val)
			case "DOMAIN-REGEX", "URL-REGEX", "USER-AGENT", "PROCESS-NAME", "PROCESS-PATH", "DEST-PORT", "SRC-IP-CIDR", "SRC-PORT", "PROTOCOL", "GEOIP", "AND", "OR", "NOT":
				stats.Unsupported++
			default:
				stats.Skipped++
			}
			continue
		}

		// Plain IP or CIDR line (e.g., zapret ipset-all.txt.backup)
		if _, err := netip.ParsePrefix(line); err == nil {
			addCIDR(line)
			continue
		}
		if _, err := netip.ParseAddr(line); err == nil {
			addCIDR(line)
			continue
		}

		// Plain wildcard / domain line
		if strings.HasPrefix(line, "+.") || strings.HasPrefix(line, "*.") || strings.HasPrefix(line, ".") {
			clean := strings.TrimLeft(line, "+*.")
			addSuffix(clean)
			continue
		}
		if looksLikeDomain(line) {
			addSuffix(line)
			continue
		}

		stats.Skipped++
	}

	if stats.Skipped == 0 {
		stats.FirstSkipped = 0
	}
	rs := &SingBoxRuleSet{Version: 3}
	if stats.Total() > len(stats.ASNs) {
		rs.Rules = []SingBoxHeadlessRule{rule}
	}
	return rs, stats
}

func looksLikeDomain(s string) bool {
	if strings.ContainsAny(s, " \t/:@<>\x00") || !strings.Contains(s, ".") {
		return false
	}
	return true
}

// CacheKey returns a deterministic filename stem for a RULE-SET URL.
func CacheKey(rawURL string) string {
	sum := sha256.Sum256([]byte(rawURL))
	return "rs_" + hex.EncodeToString(sum[:8])
}

// CacheManager manages atomic disk caching of converted rule-sets with direct/VPN fallback.
type CacheManager struct {
	Context      context.Context
	Dir          string
	DirectClient *http.Client
	ProxyClient  *http.Client // Optional HTTP client routed through active VPN tunnel
}

// NewCacheManager creates a CacheManager storing JSON rule-sets inside dir.
func NewCacheManager(dir string) *CacheManager {
	return &CacheManager{
		Dir:          dir,
		DirectClient: &http.Client{Timeout: 20 * time.Second},
	}
}

// PathForURL returns the cached JSON rule-set path for the given URL.
func (c *CacheManager) PathForURL(rawURL string) string {
	return filepath.Join(c.Dir, CacheKey(rawURL)+".json")
}

// Refresh fetches a remote RULE-SET (trying preferVPN first if available, then falling back),
// validates and converts it to sing-box rule-set JSON, and atomically writes it to disk.
func (c *CacheManager) Refresh(rawURL string, preferVPN bool) (path string, stats Stats, usedVPN bool, err error) {
	if err := os.MkdirAll(c.Dir, 0o755); err != nil {
		return "", Stats{}, false, fmt.Errorf("mkdir cache dir: %w", err)
	}

	body, usedVPN, err := c.fetchWithFallback(rawURL, preferVPN)
	if err != nil {
		return "", Stats{}, usedVPN, err
	}

	rs, stats := ParseRuleSet(string(body))
	if stats.Skipped > 0 {
		return "", stats, usedVPN, fmt.Errorf("строка %d не поддерживается, пропущено записей %d", stats.FirstSkipped, stats.Skipped)
	}
	if stats.Total() == 0 {
		return "", stats, usedVPN, fmt.Errorf("список не содержит правил")
	}

	encoded, err := json.Marshal(rs)
	if err != nil {
		return "", stats, usedVPN, err
	}

	target := c.PathForURL(rawURL)
	if err := atomicWriteFile(target, encoded, 0o644); err != nil {
		return "", stats, usedVPN, err
	}
	return target, stats, usedVPN, nil
}

func (c *CacheManager) fetchWithFallback(rawURL string, preferVPN bool) ([]byte, bool, error) {
	type attempt struct {
		client *http.Client
		viaVPN bool
	}

	var order []attempt
	if preferVPN && c.ProxyClient != nil {
		order = append(order, attempt{c.ProxyClient, true}, attempt{c.DirectClient, false})
	} else {
		order = append(order, attempt{c.DirectClient, false})
		if c.ProxyClient != nil {
			order = append(order, attempt{c.ProxyClient, true})
		}
	}

	var lastErr error
	for _, att := range order {
		if att.client == nil {
			continue
		}
		ctx := c.Context
		if ctx == nil {
			ctx = context.Background()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, false, err
		}
		resp, err := att.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		const maxFetchBytes = 32 << 20 // 32 MB safety limit
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxFetchBytes+1))
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if len(data) > maxFetchBytes {
			lastErr = fmt.Errorf("превышен лимит в %d байт", maxFetchBytes)
			continue
		}
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Range") != "" {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		trimmed := strings.TrimSpace(string(data[:min(len(data), 512)]))
		lowerHead := strings.ToLower(trimmed)
		if len(data) == 0 || strings.HasPrefix(lowerHead, "<!doctype html") || strings.HasPrefix(lowerHead, "<html") {
			lastErr = fmt.Errorf("получен пустой ответ или HTML вместо файла")
			continue
		}
		return data, att.viaVPN, nil
	}
	return nil, false, fmt.Errorf("ошибка загрузки: %w", lastErr)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
