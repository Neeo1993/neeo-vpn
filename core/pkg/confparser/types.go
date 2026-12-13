package confparser

// Policy is the routing decision for a rule.
type Policy string

const (
	PolicyPROXY  Policy = "PROXY"
	PolicyDIRECT Policy = "DIRECT"
	PolicyREJECT Policy = "REJECT"
)

// RuleType identifies a Shadowrocket/Surge rule directive.
type RuleType string

const (
	RuleDomain        RuleType = "DOMAIN"
	RuleDomainSuffix  RuleType = "DOMAIN-SUFFIX"
	RuleDomainKeyword RuleType = "DOMAIN-KEYWORD"
	RuleIPCIDR        RuleType = "IP-CIDR"
	RuleIPCIDR6       RuleType = "IP-CIDR6"
	RuleDstPort       RuleType = "DST-PORT"
	RuleGeoIP         RuleType = "GEOIP"
	RuleIPASN         RuleType = "IP-ASN"
	RuleProcessName   RuleType = "PROCESS-NAME"
	RuleRuleSet       RuleType = "RULE-SET"
	RuleFinal         RuleType = "FINAL"
)

// GeneralConfig captures [General] settings.
// ExplicitKeys tracks which directives were explicitly defined so that
// Additional Modules only override keys they actually specify.
type GeneralConfig struct {
	BypassSystem                  bool     `json:"bypass_system"`
	IPv6                          bool     `json:"ipv6"`
	PreferIPv6                    bool     `json:"prefer_ipv6"`
	PrivateIPAnswer               bool     `json:"private_ip_answer"`
	DNSDirectSystem               bool     `json:"dns_direct_system"`
	DNSFallbackSystem             bool     `json:"dns_fallback_system"`
	DNSDirectFallbackProxy        bool     `json:"dns_direct_fallback_proxy"`
	DNSCache                      bool     `json:"dns_cache"`
	DNSResolverStaleCache         bool     `json:"dns_resolver_stale_cache"`
	DNSServers                    []string `json:"dns_servers,omitempty"`
	FallbackDNSServers            []string `json:"fallback_dns_servers,omitempty"`
	SkipProxy                     []string `json:"skip_proxy,omitempty"`
	TunExcludedRoutes             []string `json:"tun_excluded_routes,omitempty"`
	ICMPAutoReply                 bool     `json:"icmp_auto_reply"`
	AlwaysRejectURLRewrite        bool     `json:"always_reject_url_rewrite"`
	UDPPolicyNotSupportedBehavior Policy   `json:"udp_policy_not_supported_behavior"`
	MTU                           int      `json:"mtu"`

	// AppendLists marks CSV keys prefixed with %APPEND% in Surge/Shadowrocket modules.
	AppendLists map[string]bool `json:"append_lists,omitempty"`
	// ExplicitKeys records lower-cased directive keys present in the source file.
	ExplicitKeys map[string]bool `json:"explicit_keys,omitempty"`
}

// DefaultGeneralConfig returns sensible defaults matching a clean TUN setup.
func DefaultGeneralConfig() GeneralConfig {
	return GeneralConfig{
		BypassSystem:                  true,
		IPv6:                          false,
		PreferIPv6:                    false,
		PrivateIPAnswer:               true,
		DNSDirectSystem:               true,
		DNSFallbackSystem:             true,
		DNSDirectFallbackProxy:        true,
		DNSCache:                      true,
		DNSResolverStaleCache:         true,
		DNSServers:                    []string{"https://1.1.1.1/dns-query"},
		FallbackDNSServers:            []string{"1.1.1.1", "8.8.8.8"},
		ICMPAutoReply:                 true,
		UDPPolicyNotSupportedBehavior: PolicyPROXY,
		MTU:                           1420,
		AppendLists:                   map[string]bool{},
		ExplicitKeys:                  map[string]bool{},
	}
}

// Rule is a single routing rule from [Rule].
type Rule struct {
	Type      RuleType `json:"type"`
	Value     string   `json:"value,omitempty"` // domain, cidr, country code, URL for RULE-SET
	Policy    Policy   `json:"policy"`
	NoResolve bool     `json:"no_resolve,omitempty"`
	DNSFailed bool     `json:"dns_failed,omitempty"`
	Source    string   `json:"source,omitempty"` // "base" or "module:<name>"
	RawLine   string   `json:"raw_line,omitempty"`
}

// Config represents a parsed Shadowrocket/Surge .conf file or module.
type Config struct {
	Name         string        `json:"name,omitempty"`
	Description  string        `json:"description,omitempty"`
	General      GeneralConfig `json:"general"`
	Rules        []Rule        `json:"rules"`
	Final        *Rule         `json:"final,omitempty"`
	InvalidRules []string      `json:"-"`
	Warnings     []string      `json:"warnings,omitempty"`
}

// Module represents an Additional Module that overrides the base .conf.
type Module struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Enabled  bool    `json:"enabled"`
	Priority int     `json:"priority"` // Lower number = higher priority
	Config   *Config `json:"config"`
}

// MergedConfig is the final deterministic result of applying enabled Modules on top of Base.
type MergedConfig struct {
	BaseName      string        `json:"base_name"`
	ActiveModules []string      `json:"active_modules"`
	General       GeneralConfig `json:"general"`
	Rules         []Rule        `json:"rules"`
	Final         Rule          `json:"final"`
	RuleSetURLs   []string      `json:"rule_set_urls"`
	Warnings      []string      `json:"warnings,omitempty"`
}
