package confparser

import (
	"strings"
	"testing"
)

const sampleRuNetConf = `# Test Shadowrocket/Surge .conf matching RU-NET_Conf.conf
[General]
bypass-system = true
ipv6 = false
prefer-ipv6 = false
private-ip-answer = true
dns-direct-system = true
dns-fallback-system = true
dns-direct-fallback-proxy = true
dns-cache = true
dns-resolver-stale-cache = true
dns-server = https://dns.adguard-dns.com/dns-query,https://9.9.9.9/dns-query
fallback-dns-server = 1.1.1.1,8.8.8.8
skip-proxy = 192.168.0.0/16,10.0.0.0/8,*.local,vpn.ads-soft.ru
tun-excluded-routes = 100.64.0.0/10,127.0.0.0/8,192.168.0.0/16
icmp-auto-reply = true
always-reject-url-rewrite = true
udp-policy-not-supported-behaviour = PROXY
mtu = 1420

[Rule]
DOMAIN-SUFFIX,battle.net,DIRECT
DOMAIN-SUFFIX,blizzard.com,DIRECT
RULE-SET,https://raw.githubusercontent.com/misha-tgshv/shadowrocket-configuration-file/main/rules/domains_community.list,PROXY
RULE-SET,https://raw.githubusercontent.com/misha-tgshv/shadowrocket-configuration-file/refs/heads/main/rules/domain_ips.list,PROXY,no-resolve
RULE-SET,https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/refs/heads/main/lists/ipset-all.txt.backup,PROXY
FINAL,DIRECT
`

const sampleAllVpnConf = `[General]
mtu = 1420
dns-server = https://dns.adguard-dns.com/dns-query

[Rule]
IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
DOMAIN-SUFFIX,ru,DIRECT
GEOIP,RU,DIRECT
FINAL,PROXY,dns-failed
`

const sampleModule = `#!name=Work Overrides
#!desc=Override MTU, append skip-proxy and force corp domain direct

[General]
mtu = 1280
skip-proxy = %APPEND% corp.internal

[Rule]
DOMAIN-SUFFIX,corp.internal,DIRECT
DOMAIN,force-proxy.ru,PROXY
`

func TestParseAndMerge_ModulePriorityOverBase(t *testing.T) {
	base, err := Parse(sampleRuNetConf, "base")
	if err != nil {
		t.Fatalf("Parse base failed: %v", err)
	}
	if len(base.Warnings) != 0 {
		t.Errorf("unexpected base warnings: %v", base.Warnings)
	}
	if base.General.MTU != 1420 || len(base.General.DNSServers) != 2 {
		t.Errorf("unexpected base general: %+v", base.General)
	}
	if base.Final == nil || base.Final.Policy != PolicyDIRECT {
		t.Errorf("expected FINAL,DIRECT, got %+v", base.Final)
	}

	modCfg, err := Parse(sampleModule, "module:Work Overrides")
	if err != nil {
		t.Fatalf("Parse module failed: %v", err)
	}
	if modCfg.Name != "Work Overrides" {
		t.Errorf("expected module name 'Work Overrides', got %q", modCfg.Name)
	}

	merged := Merge(base, []*Module{
		{
			ID:       "mod-1",
			Name:     "Work Overrides",
			Enabled:  true,
			Priority: 10,
			Config:   modCfg,
		},
	})

	// Module overrides MTU without wiping DNSServers from base
	if merged.General.MTU != 1280 {
		t.Errorf("expected MTU overridden to 1280, got %d", merged.General.MTU)
	}
	if len(merged.General.DNSServers) != 2 {
		t.Errorf("expected base DNSServers preserved, got %v", merged.General.DNSServers)
	}
	// %APPEND% keeps base skip-proxy and adds corp.internal
	if len(merged.General.SkipProxy) != 5 || merged.General.SkipProxy[4] != "corp.internal" {
		t.Errorf("expected appended skip-proxy, got %v", merged.General.SkipProxy)
	}
	// Module rules must come BEFORE base rules
	if len(merged.Rules) != 7 {
		t.Fatalf("expected 7 total rules, got %d", len(merged.Rules))
	}
	if merged.Rules[0].Value != "corp.internal" || merged.Rules[0].Source != "module:Work Overrides" {
		t.Errorf("expected module rule first, got %+v", merged.Rules[0])
	}
	if merged.Rules[2].Value != "battle.net" || merged.Rules[2].Source != "base" {
		t.Errorf("expected base rule after module rules, got %+v", merged.Rules[2])
	}
	// Deduplicated RULE-SET URLs
	if len(merged.RuleSetURLs) != 3 {
		t.Errorf("expected 3 rule-set URLs, got %v", merged.RuleSetURLs)
	}
}

func TestParseAllVPN_GeoIPAndFinalDNSFailed(t *testing.T) {
	cfg, err := Parse(sampleAllVpnConf, "base")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if cfg.Final == nil || cfg.Final.Policy != PolicyPROXY || !cfg.Final.DNSFailed {
		t.Errorf("expected FINAL,PROXY,dns-failed, got %+v", cfg.Final)
	}
	if len(cfg.Rules) != 3 || cfg.Rules[2].Type != RuleGeoIP || cfg.Rules[2].Value != "RU" {
		t.Errorf("expected GEOIP,RU,DIRECT rule, got %+v", cfg.Rules)
	}
}

func TestDestinationPortValidation(t *testing.T) {
	cfg, err := Parse("[Rule]\ndst-port, 1 ,reject\nDST-PORT,65535,DIRECT // upper bound\n", "module:ports")
	if err != nil || len(cfg.Warnings) != 0 || len(cfg.Rules) != 2 {
		t.Fatalf("valid destination ports: %+v, %v", cfg, err)
	}
	if r := cfg.Rules[0]; r.Type != RuleDstPort || r.Value != "1" || r.Policy != PolicyREJECT || r.Source != "module:ports" {
		t.Fatalf("unexpected port rule: %+v", r)
	}
	for _, invalid := range []string{"", "0", "-1", "65536", "1.5", "443tcp", "0x50"} {
		cfg, err := Parse("[Rule]\nDST-PORT,"+invalid+",DIRECT\nFINAL,PROXY", "base")
		if err != nil || len(cfg.Rules) != 0 || len(cfg.Warnings) != 1 ||
			!strings.Contains(cfg.Warnings[0], "Строка 2 [Rule]. DST-PORT") || cfg.Final == nil || cfg.Final.Policy != PolicyPROXY {
			t.Errorf("bad port %q should only skip its own line: %+v, %v", invalid, cfg, err)
		}
	}
}
