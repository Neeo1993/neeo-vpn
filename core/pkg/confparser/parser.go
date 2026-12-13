package confparser

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Parse parses a Shadowrocket/Surge .conf or .sgmodule text into a Config.
// sourceLabel identifies where rules originated (e.g., "base" or "module:MyRules").
func Parse(raw string, sourceLabel string) (*Config, error) {
	if sourceLabel == "" {
		sourceLabel = "base"
	}

	cfg := &Config{
		General: GeneralConfig{
			AppendLists:  map[string]bool{},
			ExplicitKeys: map[string]bool{},
		},
	}

	raw = strings.TrimPrefix(raw, "\uFEFF") // Strip UTF-8 BOM if present
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")

	section := ""
	lines := strings.Split(raw, "\n")

	for idx, origLine := range lines {
		lineNum := idx + 1
		line := strings.TrimSpace(origLine)
		if line == "" {
			continue
		}

		// Parse Surge/Shadowrocket module metadata headers (#!name=..., #!desc=...)
		if strings.HasPrefix(line, "#!") {
			meta := strings.TrimSpace(line[2:])
			if kv := strings.SplitN(meta, "=", 2); len(kv) == 2 {
				k := strings.ToLower(strings.TrimSpace(kv[0]))
				v := strings.TrimSpace(kv[1])
				switch k {
				case "name":
					cfg.Name = v
				case "desc", "description":
					cfg.Description = v
				}
			}
			continue
		}

		// Skip comments
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}

		// Section header: [General], [Rule], [Host], etc.
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}

		switch section {
		case "general":
			if err := parseGeneralLine(line, &cfg.General); err != nil {
				key, _, _ := strings.Cut(line, "=")
				key = strings.ToLower(strings.TrimSpace(key))
				delete(cfg.General.ExplicitKeys, key)
				msg := fmt.Sprintf("Строка %d [General]. %v", lineNum, err)
				cfg.Warnings = append(cfg.Warnings, msg)
				switch key {
				case "dns-direct-system", "dns-fallback-system", "dns-direct-fallback-proxy", "dns-server", "fallback-dns-server", "private-ip-answer":
					cfg.InvalidRules = append(cfg.InvalidRules, msg)
				}
			}
		case "rule":
			rule, err := parseRuleLine(line, sourceLabel)
			if err == nil && rule.Type == RuleFinal && cfg.Final != nil {
				err = fmt.Errorf("повторная директива FINAL")
			}
			if err != nil {
				msg := fmt.Sprintf("Строка %d [Rule]. %v", lineNum, err)
				cfg.InvalidRules = append(cfg.InvalidRules, msg)
				cfg.Warnings = append(cfg.Warnings, msg)
				continue
			}
			if rule.Type == RuleFinal {
				r := rule
				cfg.Final = &r
			} else {
				cfg.Rules = append(cfg.Rules, rule)
			}
		default:
			// Ignore unsupported sections gracefully (e.g. [URL Rewrite], [MITM])
		}
	}

	return cfg, nil
}

func parseGeneralLine(line string, g *GeneralConfig) error {
	kv := strings.SplitN(line, "=", 2)
	if len(kv) != 2 {
		return fmt.Errorf("ожидается параметр = значение")
	}

	key := strings.ToLower(strings.TrimSpace(kv[0]))
	val := strings.TrimSpace(kv[1])
	g.ExplicitKeys[key] = true

	parseBool := func(s string) (bool, error) {
		switch strings.ToLower(s) {
		case "true", "1", "yes", "on":
			return true, nil
		case "false", "0", "no", "off":
			return false, nil
		default:
			return false, fmt.Errorf("для %s ожидается true или false, применено исходное значение", key)
		}
	}

	parseList := func(s string) []string {
		if strings.HasPrefix(s, "%APPEND%") {
			g.AppendLists[key] = true
			s = strings.TrimSpace(strings.TrimPrefix(s, "%APPEND%"))
		}
		parts := strings.Split(s, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if t := strings.TrimSpace(p); t != "" {
				out = append(out, t)
			}
		}
		return out
	}

	var err error
	switch key {
	case "bypass-system":
		g.BypassSystem, err = parseBool(val)
	case "ipv6":
		g.IPv6, err = parseBool(val)
	case "prefer-ipv6":
		g.PreferIPv6, err = parseBool(val)
	case "private-ip-answer":
		g.PrivateIPAnswer, err = parseBool(val)
	case "dns-direct-system":
		g.DNSDirectSystem, err = parseBool(val)
	case "dns-fallback-system":
		g.DNSFallbackSystem, err = parseBool(val)
	case "dns-direct-fallback-proxy":
		g.DNSDirectFallbackProxy, err = parseBool(val)
	case "dns-cache":
		g.DNSCache, err = parseBool(val)
	case "dns-resolver-stale-cache":
		g.DNSResolverStaleCache, err = parseBool(val)
	case "icmp-auto-reply":
		g.ICMPAutoReply, err = parseBool(val)
	case "always-reject-url-rewrite":
		g.AlwaysRejectURLRewrite, err = parseBool(val)
	case "dns-server":
		g.DNSServers = parseList(val)
	case "fallback-dns-server":
		g.FallbackDNSServers = parseList(val)
	case "skip-proxy":
		g.SkipProxy = parseList(val)
	case "tun-excluded-routes":
		g.TunExcludedRoutes = parseList(val)
	case "udp-policy-not-supported-behaviour", "udp-policy-not-supported-behavior":
		g.UDPPolicyNotSupportedBehavior = normalizePolicy(val)
	case "mtu":
		n, perr := strconv.Atoi(val)
		if perr != nil || n < 576 || n > 9000 {
			return fmt.Errorf("MTU должен быть от 576 до 9000")
		}
		g.MTU = n
	default:
		if key == "always-real-ip" && val == "*" { // Neeo uses real DNS answers, no FakeIP.
			delete(g.ExplicitKeys, key)
			return nil
		}
		if strings.Contains(key, "dns") {
			return fmt.Errorf("параметр %q не поддерживается, выбор DNS не изменится", key)
		}
		return fmt.Errorf("параметр %q не поддерживается и будет пропущен", key)
	}
	return err
}

func parseRuleLine(line string, sourceLabel string) (Rule, error) {
	// Strip inline comments only outside URLs (e.g. " // comment")
	if idx := strings.Index(line, " //"); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}

	parts := strings.Split(line, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	kind := RuleType(strings.ToUpper(parts[0]))
	r := Rule{Type: kind, Source: sourceLabel, RawLine: line}
	idx := 2
	if kind == RuleFinal {
		idx = 1
	}
	if len(parts) <= idx {
		return Rule{}, fmt.Errorf("неполное правило %s, отсутствует политика", kind)
	}
	if idx == 2 {
		r.Value = parts[1]
	}
	switch strings.ToUpper(parts[idx]) {
	case "PROXY", "DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP":
		r.Policy = normalizePolicy(parts[idx])
	default:
		return Rule{}, fmt.Errorf("%s требует политику PROXY, DIRECT или REJECT", kind)
	}
	for _, opt := range parts[idx+1:] {
		switch strings.ToLower(opt) {
		case "no-resolve":
			if kind == RuleFinal {
				return Rule{}, fmt.Errorf("FINAL не поддерживает no-resolve")
			}
			r.NoResolve = true
		case "dns-failed":
			r.DNSFailed = true
		default:
			return Rule{}, fmt.Errorf("неподдерживаемый параметр правила %s", kind)
		}
	}
	if kind == RuleFinal {
		return r, nil
	}
	return r, ValidateRule(r)
}

// ValidateRule is also used for rules supplied by the visual editor.
func ValidateRule(r Rule) error {
	v := strings.TrimSpace(r.Value)
	if v == "" || strings.ContainsAny(v, "\r\n\x00") {
		return fmt.Errorf("%s — отсутствует или повреждено значение", r.Type)
	}
	if r.Policy != PolicyDIRECT && r.Policy != PolicyPROXY && r.Policy != PolicyREJECT {
		return fmt.Errorf("недопустимая политика %s", r.Type)
	}
	switch r.Type {
	case RuleDomain, RuleDomainSuffix:
		if strings.ContainsAny(v, " \t/,:") {
			return fmt.Errorf("некорректный домен %s", r.Type)
		}
	case RuleDomainKeyword, RuleProcessName:
	case RuleIPCIDR, RuleIPCIDR6:
		prefix, err := netip.ParsePrefix(v)
		if err != nil || prefix.Addr().Is6() != (r.Type == RuleIPCIDR6) {
			return fmt.Errorf("%s требует корректную сеть CIDR", r.Type)
		}
	case RuleDstPort:
		_, err := ParseDestinationPort(v)
		return err
	case RuleGeoIP:
		s := strings.ToUpper(v)
		if s != "LAN" && s != "PRIVATE" && (len(s) != 2 || s[0] < 'A' || s[0] > 'Z' || s[1] < 'A' || s[1] > 'Z') {
			return fmt.Errorf("некорректный код страны GEOIP")
		}
	case RuleIPASN:
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(v), "AS"), 10, 32)
		if err != nil || n == 0 {
			return fmt.Errorf("некорректный номер IP-ASN")
		}
	case RuleRuleSet:
		u, err := url.Parse(v)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("RULE-SET требует адрес HTTP или HTTPS")
		}
	default:
		return fmt.Errorf("не поддерживается правило маршрутизации %q (%s)", r.Type, r.Policy)
	}
	return nil
}

// ParseDestinationPort validates a single decimal DST-PORT from a file or a custom rule.
func ParseDestinationPort(value string) (uint16, error) {
	port, err := strconv.ParseUint(strings.TrimSpace(value), 10, 16)
	if err != nil || port == 0 {
		return 0, fmt.Errorf("DST-PORT: ожидается номер порта от 1 до 65535, получено %q", value)
	}
	return uint16(port), nil
}

func normalizePolicy(raw string) Policy {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "DIRECT":
		return PolicyDIRECT
	case "REJECT", "REJECT-TINYGIF", "REJECT-DROP":
		return PolicyREJECT
	default:
		return PolicyPROXY
	}
}
