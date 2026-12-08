package ruleset

import "testing"

func TestParseRuleSet_MixedShadowrocketAndRawIPSet(t *testing.T) {
	raw := `# Mixed rule-set sample
DOMAIN-SUFFIX,telegram.org
DOMAIN-SUFFIX,t.me
DOMAIN,api.telegram.org
DOMAIN-KEYWORD,discord
IP-CIDR,149.154.160.0/20,no-resolve
IP-CIDR6,2001:67c:4e8::/48,no-resolve

# Plain IP/CIDR entries (like zapret ipset-all.txt.backup)
91.108.56.0/22
1.1.1.1

# Clash payload syntax
payload:
  - 'DOMAIN-SUFFIX,youtube.com'
  - '+.googlevideo.com'
`

	rs, stats := ParseRuleSet(raw)
	if stats.Domains != 1 {
		t.Errorf("expected 1 exact domain, got %d", stats.Domains)
	}
	if stats.DomainSuffixes != 4 {
		t.Errorf("expected 4 domain suffixes, got %d", stats.DomainSuffixes)
	}
	if stats.DomainKeywords != 1 {
		t.Errorf("expected 1 domain keyword, got %d", stats.DomainKeywords)
	}
	if stats.IPCIDRs != 4 {
		t.Errorf("expected 4 IP CIDRs, got %d", stats.IPCIDRs)
	}
	if rs.Version != 3 || len(rs.Rules) != 1 {
		t.Fatalf("unexpected sing-box rule-set header: %+v", rs)
	}
}
