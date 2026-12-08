package confparser

import (
	"sort"
)

// Merge combines the base .conf with enabled Additional Modules.
// Enabled modules have strictly higher priority than base:
//   - [General]: module keys override base keys (or append when %APPEND% is used).
//   - [Rule]: module rules are evaluated BEFORE base rules, ordered by ascending Priority.
//   - FINAL: highest-priority module with a FINAL directive overrides base FINAL.
func Merge(base *Config, modules []*Module) *MergedConfig {
	merged := &MergedConfig{
		General: DefaultGeneralConfig(),
		Final: Rule{
			Type:   RuleFinal,
			Policy: PolicyDIRECT,
			Source: "default",
		},
	}

	if base != nil {
		merged.BaseName = base.Name
		applyGeneral(&merged.General, &base.General)
		merged.Warnings = append(merged.Warnings, base.Warnings...)
		if base.Final != nil {
			merged.Final = *base.Final
		}
	}

	// Collect and sort enabled modules (lower Priority number = higher precedence).
	enabled := make([]*Module, 0, len(modules))
	for _, m := range modules {
		if m != nil && m.Enabled && m.Config != nil {
			enabled = append(enabled, m)
		}
	}
	sort.SliceStable(enabled, func(i, j int) bool {
		return enabled[i].Priority < enabled[j].Priority
	})

	// Apply [General] from lowest-priority module up to highest-priority module
	// so that highest-priority module wins on conflicts.
	for i := len(enabled) - 1; i >= 0; i-- {
		m := enabled[i]
		applyGeneral(&merged.General, &m.Config.General)
		if m.Config.Final != nil {
			merged.Final = *m.Config.Final
		}
	}

	// Prepend module [Rule] lists in priority order (highest priority first).
	for _, m := range enabled {
		merged.ActiveModules = append(merged.ActiveModules, m.Name)
		merged.Warnings = append(merged.Warnings, m.Config.Warnings...)
		for _, r := range m.Config.Rules {
			if r.Source == "" || r.Source == "base" {
				r.Source = "module:" + m.Name
			}
			merged.Rules = append(merged.Rules, r)
		}
	}

	// Append base rules after all module rules.
	if base != nil {
		merged.Rules = append(merged.Rules, base.Rules...)
	}

	// Deduplicate all referenced RULE-SET URLs preserving evaluation order.
	seen := map[string]bool{}
	for _, r := range merged.Rules {
		if r.Type == RuleRuleSet && r.Value != "" && !seen[r.Value] {
			seen[r.Value] = true
			merged.RuleSetURLs = append(merged.RuleSetURLs, r.Value)
		}
	}

	return merged
}

func applyGeneral(dst *GeneralConfig, src *GeneralConfig) {
	if src == nil || len(src.ExplicitKeys) == 0 {
		return
	}
	for k := range src.ExplicitKeys {
		dst.ExplicitKeys[k] = true
		switch k {
		case "bypass-system":
			dst.BypassSystem = src.BypassSystem
		case "ipv6":
			dst.IPv6 = src.IPv6
		case "prefer-ipv6":
			dst.PreferIPv6 = src.PreferIPv6
		case "private-ip-answer":
			dst.PrivateIPAnswer = src.PrivateIPAnswer
		case "dns-direct-system":
			dst.DNSDirectSystem = src.DNSDirectSystem
		case "dns-fallback-system":
			dst.DNSFallbackSystem = src.DNSFallbackSystem
		case "dns-direct-fallback-proxy":
			dst.DNSDirectFallbackProxy = src.DNSDirectFallbackProxy
		case "dns-cache":
			dst.DNSCache = src.DNSCache
		case "dns-resolver-stale-cache":
			dst.DNSResolverStaleCache = src.DNSResolverStaleCache
		case "icmp-auto-reply":
			dst.ICMPAutoReply = src.ICMPAutoReply
		case "always-reject-url-rewrite":
			dst.AlwaysRejectURLRewrite = src.AlwaysRejectURLRewrite
		case "udp-policy-not-supported-behaviour", "udp-policy-not-supported-behavior":
			dst.UDPPolicyNotSupportedBehavior = src.UDPPolicyNotSupportedBehavior
		case "mtu":
			dst.MTU = src.MTU
		case "dns-server":
			dst.DNSServers = mergeList(dst.DNSServers, src.DNSServers, src.AppendLists[k])
		case "fallback-dns-server":
			dst.FallbackDNSServers = mergeList(dst.FallbackDNSServers, src.FallbackDNSServers, src.AppendLists[k])
		case "skip-proxy":
			dst.SkipProxy = mergeList(dst.SkipProxy, src.SkipProxy, src.AppendLists[k])
		case "tun-excluded-routes":
			dst.TunExcludedRoutes = mergeList(dst.TunExcludedRoutes, src.TunExcludedRoutes, src.AppendLists[k])
		}
	}
}

func mergeList(base, override []string, appendMode bool) []string {
	if !appendMode {
		out := make([]string, len(override))
		copy(out, override)
		return out
	}
	seen := make(map[string]bool, len(base)+len(override))
	out := make([]string, 0, len(base)+len(override))
	for _, v := range base {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, v := range override {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
