package confparser

import (
	"fmt"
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
				cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("line %d [General]: %v", lineNum, err))
			}
		case "rule":
			rule, err := parseRuleLine(line, sourceLabel)
			if err != nil {
				cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("line %d [Rule]: %v", lineNum, err))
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
		return fmt.Errorf("expected key = value, got %q", line)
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
			return false, fmt.Errorf("invalid boolean %q for %s", s, key)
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
			return fmt.Errorf("invalid mtu %q", val)
		}
		g.MTU = n
	default:
		// Unknown general keys are ignored without failing parsing.
		delete(g.ExplicitKeys, key)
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
	if len(parts) < 2 {
		return Rule{}, fmt.Errorf("malformed rule %q", line)
	}

	ruleType := RuleType(strings.ToUpper(parts[0]))
	rule := Rule{
		Type:    ruleType,
		Source:  sourceLabel,
		RawLine: line,
	}

	if ruleType == RuleFinal {
		rule.Policy = normalizePolicy(parts[1])
		for _, opt := range parts[2:] {
			if strings.EqualFold(opt, "dns-failed") {
				rule.DNSFailed = true
			}
		}
		return rule, nil
	}

	if len(parts) < 3 {
		return Rule{}, fmt.Errorf("rule %s requires value and policy: %q", ruleType, line)
	}

	switch ruleType {
	case RuleDomain, RuleDomainSuffix, RuleDomainKeyword,
		RuleIPCIDR, RuleIPCIDR6, RuleGeoIP, RuleIPASN,
		RuleProcessName, RuleRuleSet:
		rule.Value = parts[1]
		rule.Policy = normalizePolicy(parts[2])
		for _, opt := range parts[3:] {
			switch strings.ToLower(opt) {
			case "no-resolve":
				rule.NoResolve = true
			case "dns-failed":
				rule.DNSFailed = true
			}
		}
		return rule, nil
	default:
		return Rule{}, fmt.Errorf("unsupported rule type %q", ruleType)
	}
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
