package compiler

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/ruleset"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

// SplitTunnelMode controls per-process split tunneling.
type SplitTunnelMode int

const (
	SplitTunnelDisabled SplitTunnelMode = iota
	SplitTunnelExclude                  // Selected processes go DIRECT
	SplitTunnelInclude                  // Only selected processes go PROXY
)

// SplitTunnelConfig configures Windows/OS process-level split tunneling.
type SplitTunnelConfig struct {
	Mode         SplitTunnelMode
	ProcessNames []string
	ProcessPaths []string
}

// RoutingMode controls global traffic routing behavior selected on the Home screen.
type RoutingMode string

const (
	RoutingModeConfig RoutingMode = "config" // Apply active .conf + custom rules + modules
	RoutingModeProxy  RoutingMode = "proxy"  // All non-LAN traffic goes via VPN proxy (ignores .conf)
	RoutingModeDirect RoutingMode = "direct" // All traffic goes direct (ignores .conf)
)

// DefaultProxyDNSServers are the default DNS servers used in global PROXY mode
// (matching the RU-NET preset config) unless customized in Settings.
var DefaultProxyDNSServers = []string{
	"https://dns.adguard-dns.com/dns-query",
	"https://9.9.9.9/dns-query",
}

// CompileInput bundles everything needed to produce the runtime sing-box (+ optional xray-core) configs.
type CompileInput struct {
	ActiveNode        *subparser.Node
	ServerIPs         []string // Resolved IPs of ActiveNode.Server (excluded from TUN to prevent routing loops)
	RoutingMode       RoutingMode
	Merged            *confparser.MergedConfig
	ProxyDNSServers   []string // custom DNS servers used in global PROXY mode (falls back to DefaultProxyDNSServers)
	AllowInsecureTLS  bool     // optional user opt-in to skip TLS cert verification globally (default false)
	SplitTunnel       SplitTunnelConfig
	RuleSetPaths      map[string]string // remote URL -> local JSON/.srs file path
	GeoIPRuleSetPaths map[string]string // uppercase ISO country code (e.g. "RU") -> local rule-set path
	ASNRuleSetPaths   map[string]string // numeric ASN (e.g. "13335") -> local rule-set path
	XrayBridgePort    uint16            // local ephemeral port used only when ActiveNode.RequiresXray == true
	XrayBridgeUser    string            // per-session random SOCKS5 username for Xray bridge (M02)
	XrayBridgePass    string            // per-session random SOCKS5 password for Xray bridge (M02)
	ClashAPIAddr      string            // e.g. "127.0.0.1:9090" for live connections/stats telemetry (loopback only)
	ClashAPISecret    string            // per-session random Bearer secret for Clash API (M01)
	StrictRuleSets    bool              // if true, fail compilation when required RULE-SET/GeoIP/ASN are missing (H07)
	CacheFilePath     string            // writable path for sing-box cache.db (critical on Android where cwd is read-only "/")
	TunInterfaceName  string            // e.g. "NeeoTUN"
	DebugMode         bool              // enables debug log level in both sing-box and xray-core
	AndroidMode       bool              // enables Android VpnService TUN stack (gvisor), package split-tunneling, and ISP DNS fallback
	SystemDNSServer   string            // optional active network DNS IP on Android (from ConnectivityManager LinkProperties)
}

// CompiledPlan is the output fed directly into libcore's engine.
type CompiledPlan struct {
	SingBoxConfig map[string]any
	XrayConfig    map[string]any // nil unless ActiveNode.RequiresXray == true
	RequiresXray  bool
	Warnings      []string
}

// Compile builds a sing-box 1.12+/1.14+ configuration and (when required, e.g. VLESS+XHTTP+ECH)
// an accompanying minimal in-process Xray-core configuration.
func Compile(in CompileInput) (*CompiledPlan, error) {
	if in.ActiveNode == nil {
		return nil, fmt.Errorf("active proxy node is required")
	}
	if in.SplitTunnel.Mode == SplitTunnelInclude {
		hasAny := false
		for _, p := range in.SplitTunnel.ProcessNames {
			if strings.TrimSpace(p) != "" {
				hasAny = true
				break
			}
		}
		for _, p := range in.SplitTunnel.ProcessPaths {
			if strings.TrimSpace(p) != "" {
				hasAny = true
				break
			}
		}
		if !hasAny {
			return nil, fmt.Errorf("раздельное туннелирование (режим «Только выбранные») требует указать хотя бы одно приложение")
		}
	}
	if in.Merged == nil {
		in.Merged = &confparser.MergedConfig{}
	}
	if in.RoutingMode == "" {
		in.RoutingMode = RoutingModeConfig
	}

	// When user selects global PROXY or DIRECT on the Home screen, bypass .conf rules & modules.
	if in.RoutingMode == RoutingModeProxy || in.RoutingMode == RoutingModeDirect {
		gen := in.Merged.General
		if gen.MTU < 576 {
			gen.MTU = 1420
		}
		gen.DNSCache = true
		if in.RoutingMode == RoutingModeProxy {
			var customProxyDNS []string
			for _, s := range in.ProxyDNSServers {
				if t := strings.TrimSpace(s); t != "" {
					customProxyDNS = append(customProxyDNS, t)
				}
			}
			if len(customProxyDNS) > 0 {
				gen.DNSServers = customProxyDNS
			} else if len(gen.DNSServers) == 0 {
				gen.DNSServers = append([]string{}, DefaultProxyDNSServers...)
			}
		}
		if len(gen.FallbackDNSServers) == 0 {
			gen.FallbackDNSServers = []string{"1.1.1.1"}
		}
		if len(gen.SkipProxy) == 0 {
			gen.SkipProxy = []string{"192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "*.local"}
		}
		finalPol := confparser.PolicyPROXY
		if in.RoutingMode == RoutingModeDirect {
			finalPol = confparser.PolicyDIRECT
			gen.DNSDirectSystem = true
		} else {
			gen.DNSDirectSystem = false
		}
		in.Merged = &confparser.MergedConfig{
			BaseName: string(in.RoutingMode),
			General:  gen,
			Final:    confparser.Rule{Type: confparser.RuleFinal, Policy: finalPol},
		}
	}

	plan := &CompiledPlan{
		RequiresXray: in.ActiveNode.RequiresXray,
		Warnings:     append([]string{}, in.Merged.Warnings...),
	}

	tunName := in.TunInterfaceName
	if tunName == "" {
		tunName = "NeeoTUN"
	}
	mtu := in.Merged.General.MTU
	if mtu < 576 {
		mtu = 1420
	}

	serverCIDRs := normalizeServerCIDRs(in.ActiveNode.Server, in.ServerIPs)

	var proxyOutbound map[string]any
	if in.ActiveNode.RequiresXray {
		bridgePort := in.XrayBridgePort
		if bridgePort == 0 {
			bridgePort = 18080
		}
		xrayCfg, err := buildXrayConfig(in.ActiveNode, bridgePort, in.XrayBridgeUser, in.XrayBridgePass, in.ServerIPs, in.DebugMode, in.AllowInsecureTLS)
		if err != nil {
			return nil, fmt.Errorf("build xray config: %w", err)
		}
		plan.XrayConfig = xrayCfg
		proxyOutbound = map[string]any{
			"type":        "socks",
			"tag":         "proxy",
			"server":      "127.0.0.1",
			"server_port": bridgePort,
			"version":     "5",
		}
		if in.XrayBridgeUser != "" || in.XrayBridgePass != "" {
			proxyOutbound["username"] = in.XrayBridgeUser
			proxyOutbound["password"] = in.XrayBridgePass
		}
	} else {
		var err error
		proxyOutbound, err = buildSingBoxOutbound(in.ActiveNode, in.AllowInsecureTLS)
		if err != nil {
			return nil, fmt.Errorf("build sing-box outbound: %w", err)
		}
	}

	routeConfig, routeWarnings, dnsRuleSpecs, routeErr := buildSingBoxRoute(in, serverCIDRs)
	if routeErr != nil {
		return nil, routeErr
	}
	plan.Warnings = append(plan.Warnings, routeWarnings...)

	dnsConfig := buildSingBoxDNS(in, dnsRuleSpecs)
	tunInbound := buildTunInbound(tunName, mtu, in.Merged.General, serverCIDRs, in.AndroidMode, in.SplitTunnel)

	// Keep sing-box at "info" level on all platforms: sing-box 1.14 already emits all proxy
	// connections, DNS exchanged/cached answers, warnings, and errors at INFO, whereas "debug"
	// only adds high-volume per-packet noise (XtlsPadding, pre-match, connection close) that
	// wastes CPU and evicts useful entries from the ring buffer.
	logLevel := "info"
	_ = in.DebugMode

	sb := map[string]any{
		"log": map[string]any{
			"level":     logLevel,
			"timestamp": true,
		},
		"dns": dnsConfig,
		"inbounds": []any{
			tunInbound,
		},
		"outbounds": []any{
			proxyOutbound,
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": routeConfig,
	}

	experimental := map[string]any{}
	if in.ClashAPIAddr != "" {
		if !isLoopbackAddr(in.ClashAPIAddr) {
			return nil, fmt.Errorf("clash_api_addr must be a loopback address, got %q", in.ClashAPIAddr)
		}
		clashCfg := map[string]any{
			"external_controller": in.ClashAPIAddr,
		}
		if in.ClashAPISecret != "" {
			clashCfg["secret"] = in.ClashAPISecret
		}
		experimental["clash_api"] = clashCfg
	}
	if in.CacheFilePath != "" {
		experimental["cache_file"] = map[string]any{
			"enabled": true,
			"path":    in.CacheFilePath,
		}
	}
	if len(experimental) > 0 {
		sb["experimental"] = experimental
	}

	plan.SingBoxConfig = sb
	return plan, nil
}

func normalizeServerCIDRs(server string, resolvedIPs []string) []string {
	seen := map[string]bool{}
	var out []string
	addIP := func(raw string) {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			return
		}
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		cidr := netip.PrefixFrom(addr.Unmap(), bits).String()
		if !seen[cidr] {
			seen[cidr] = true
			out = append(out, cidr)
		}
	}
	addIP(server)
	for _, ip := range resolvedIPs {
		addIP(ip)
	}
	return out
}

func buildTunInbound(name string, mtu int, gen confparser.GeneralConfig, serverCIDRs []string, androidMode bool, split SplitTunnelConfig) map[string]any {
	addrs := []string{"172.19.0.1/30"}
	if gen.IPv6 {
		addrs = append(addrs, "fdfe:dcba:9876::1/126")
	}

	stack := "system"
	if androidMode {
		stack = "gvisor"
		// On Android, gVisor TUN is purely local kernel<->userspace IPC (not wire MTU).
		// Official sing-box for Android defaults to MTU 9000 with GSO enabled, avoiding 6x
		// extra TUN syscalls and TCP segmentation when desktop .conf profiles specify 1420.
		if mtu <= 1500 {
			mtu = 9000
		}
	}

	inbound := map[string]any{
		"type":                     "tun",
		"tag":                      "tun-in",
		"interface_name":           name,
		"address":                  addrs,
		"mtu":                      mtu,
		"auto_route":               true,
		"strict_route":             true,
		"stack":                    stack,
		"endpoint_independent_nat": true,
	}

	if androidMode && split.Mode != SplitTunnelDisabled && len(split.ProcessNames) > 0 {
		var pkgs []string
		for _, p := range split.ProcessNames {
			p = strings.TrimSpace(p)
			if p != "" {
				pkgs = append(pkgs, p)
			}
		}
		if len(pkgs) > 0 {
			if split.Mode == SplitTunnelInclude {
				inbound["include_package"] = pkgs
			} else if split.Mode == SplitTunnelExclude {
				inbound["exclude_package"] = pkgs
			}
		}
	}

	// Exclude both conf tun-excluded-routes and the VPN server's own IP(s) so embedded
	// Xray-core / Cronet sockets never loop back into the TUN adapter.
	seen := map[string]bool{}
	var excluded []string
	for _, cidr := range gen.TunExcludedRoutes {
		if !seen[cidr] {
			seen[cidr] = true
			excluded = append(excluded, cidr)
		}
	}
	for _, cidr := range serverCIDRs {
		if !seen[cidr] {
			seen[cidr] = true
			excluded = append(excluded, cidr)
		}
	}
	if len(excluded) > 0 {
		inbound["route_exclude_address"] = excluded
	}
	return inbound
}

type dnsRuleSpec struct {
	domains        []string
	domainSuffixes []string
	domainKeywords []string
	ruleSetTags    []string
	policy         confparser.Policy
}

// buildSingBoxDNS emits sing-box 1.12+/1.14+ typed DNS servers and per-route DNS rules.
func buildSingBoxDNS(in CompileInput, dnsSpecs []dnsRuleSpec) map[string]any {
	merged := in.Merged
	// Bootstrap resolver for DoH hostnames and the VPN server hostname itself.
	bootstrapIP := "1.1.1.1"
	for _, fb := range merged.General.FallbackDNSServers {
		if _, err := netip.ParseAddr(strings.TrimSpace(fb)); err == nil {
			bootstrapIP = strings.TrimSpace(fb)
			break
		}
	}

	bootstrapTag := "dns-bootstrap"
	localDNSSrv := map[string]any{
		"tag":  "dns-local",
		"type": "local",
	}
	if in.AndroidMode {
		// Android has no /etc/resolv.conf; use the active physical network's DNS IP over UDP
		// so DIRECT domains, DoH hostnames, and the VPN server domain resolve fast (~2-15ms)
		// without hitting 1.1.1.1:53 UDP (which RU ISP DPI often throttles or drops).
		localIP := strings.TrimSpace(in.SystemDNSServer)
		if _, err := netip.ParseAddr(localIP); err == nil {
			bootstrapTag = "dns-local"
		} else {
			localIP = bootstrapIP
		}
		localDNSSrv = map[string]any{
			"tag":         "dns-local",
			"type":        "udp",
			"server":      localIP,
			"server_port": 53,
		}
	} else if in.RoutingMode == RoutingModeProxy || in.RoutingMode == RoutingModeDirect {
		// In global PROXY / DIRECT modes there is no .conf fallback-dns-server;
		// use the OS system DNS to resolve the VPN server and DoH hostnames directly.
		bootstrapTag = "dns-local"
	}
	servers := []any{
		localDNSSrv,
		map[string]any{
			"tag":         "dns-bootstrap",
			"type":        "udp",
			"server":      bootstrapIP,
			"server_port": 53,
		},
	}

	proxyDNSTag := bootstrapTag
	for i, raw := range merged.General.DNSServers {
		tag := fmt.Sprintf("dns-remote-%d", i)
		srv := parseTypedDNSServer(tag, raw, bootstrapTag, "proxy")
		if srv != nil {
			servers = append(servers, srv)
			if proxyDNSTag == bootstrapTag {
				proxyDNSTag = tag
			}
		}
	}

	finalDNS := proxyDNSTag
	if merged.Final.Policy == confparser.PolicyDIRECT && merged.General.DNSDirectSystem {
		finalDNS = "dns-local"
	}

	var dnsRules []any
	// Always resolve the active VPN server hostname directly (never through proxy)
	// to avoid a circular dependency on startup or reconnect.
	if in.ActiveNode != nil && in.ActiveNode.Server != "" {
		if _, err := netip.ParseAddr(in.ActiveNode.Server); err != nil {
			dnsRules = append(dnsRules, map[string]any{
				"domain": []string{in.ActiveNode.Server},
				"server": bootstrapTag,
			})
		}
	}

	// Route DNS queries for PROXY-matched domains/rule-sets through remote DoH over proxy
	// (preventing ISP DNS poisoning), and DIRECT domains through local DNS.
	for _, spec := range dnsSpecs {
		targetServer := proxyDNSTag
		if spec.policy == confparser.PolicyDIRECT {
			if merged.General.DNSDirectSystem {
				targetServer = "dns-local"
			} else {
				targetServer = "dns-bootstrap"
			}
		} else if spec.policy == confparser.PolicyREJECT {
			continue
		}

		rule := map[string]any{"server": targetServer}
		if len(spec.domains) > 0 {
			rule["domain"] = spec.domains
		}
		if len(spec.domainSuffixes) > 0 {
			rule["domain_suffix"] = spec.domainSuffixes
		}
		if len(spec.domainKeywords) > 0 {
			rule["domain_keyword"] = spec.domainKeywords
		}
		if len(spec.ruleSetTags) > 0 {
			rule["rule_set"] = spec.ruleSetTags
		}
		dnsRules = append(dnsRules, rule)
	}

	strategy := "ipv4_only"
	if merged.General.IPv6 {
		if merged.General.PreferIPv6 {
			strategy = "prefer_ipv6"
		} else {
			strategy = "prefer_ipv4"
		}
	}

	dnsCfg := map[string]any{
		"servers":       servers,
		"final":         finalDNS,
		"strategy":      strategy,
		"disable_cache": !merged.General.DNSCache,
	}
	if len(dnsRules) > 0 {
		dnsCfg["rules"] = dnsRules
	}
	return dnsCfg
}

func parseTypedDNSServer(tag, raw, domainResolver, detour string) map[string]any {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if strings.HasPrefix(raw, "https://") {
		u, err := url.Parse(raw)
		if err != nil {
			return nil
		}
		port := 443
		if p := u.Port(); p != "" {
			if n, err := strconv.Atoi(p); err == nil {
				port = n
			}
		}
		path := u.Path
		if path == "" {
			path = "/dns-query"
		}
		return map[string]any{
			"tag":             tag,
			"type":            "https",
			"server":          u.Hostname(),
			"server_port":     port,
			"path":            path,
			"domain_resolver": domainResolver,
			"detour":          detour,
		}
	}
	if strings.HasPrefix(raw, "tls://") {
		u, err := url.Parse(raw)
		if err != nil {
			return nil
		}
		return map[string]any{
			"tag":             tag,
			"type":            "tls",
			"server":          u.Hostname(),
			"server_port":     853,
			"domain_resolver": domainResolver,
			"detour":          detour,
		}
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return map[string]any{
			"tag":         tag,
			"type":        "udp",
			"server":      addr.String(),
			"server_port": 53,
			"detour":      detour,
		}
	}
	return nil
}

func buildSingBoxRoute(in CompileInput, serverCIDRs []string) (map[string]any, []string, []dnsRuleSpec, error) {
	var (
		rules    []any
		ruleSets []any
		warnings []string
		dnsSpecs []dnsRuleSpec
		seenRS   = map[string]bool{}
	)

	// 1. Sniff protocols & hijack DNS inside TUN first (sing-box 1.12+ rule actions).
	rules = append(rules,
		map[string]any{"action": "sniff"},
		map[string]any{"protocol": "dns", "action": "hijack-dns"},
	)

	// 1b. NaiveProxy is TCP-only (HTTP/2 / QUIC tunnel carries TCP streams, not arbitrary UDP).
	// Rejecting QUIC / UDP:443 makes browsers immediately use fast TCP/HTTPS instead of stalling
	// and flooding logs with "UDP is not supported by outbound: proxy".
	if in.ActiveNode != nil && in.ActiveNode.Protocol == subparser.ProtocolNaive {
		rules = append(rules,
			map[string]any{"protocol": "quic", "action": "reject"},
			map[string]any{"network": "udp", "port": 443, "action": "reject"},
		)
	}

	// 2. Anti-loop guard: our own service/app process and the VPN server IP/domain
	// MUST ALWAYS bypass the proxy outbound so embedded Xray-core / Cronet never loop.
	if !in.AndroidMode {
		rules = append(rules, map[string]any{
			"process_name": []string{"neeo-vpn.exe", "neeo-service.exe"},
			"outbound":     "direct",
		})
	}
	if in.ActiveNode != nil && in.ActiveNode.Server != "" {
		if _, err := netip.ParseAddr(in.ActiveNode.Server); err != nil {
			rules = append(rules, map[string]any{
				"domain":   []string{in.ActiveNode.Server},
				"outbound": "direct",
			})
		}
	}
	if len(serverCIDRs) > 0 {
		rules = append(rules, map[string]any{
			"ip_cidr":  serverCIDRs,
			"outbound": "direct",
		})
	}

	// 3. Per-process Split Tunneling (Windows/Desktop; on Android handled at VpnService TUN level)
	if !in.AndroidMode && in.SplitTunnel.Mode != SplitTunnelDisabled &&
		(len(in.SplitTunnel.ProcessNames) > 0 || len(in.SplitTunnel.ProcessPaths) > 0) {
		procRule := map[string]any{}
		if len(in.SplitTunnel.ProcessNames) > 0 {
			procRule["process_name"] = in.SplitTunnel.ProcessNames
		}
		if len(in.SplitTunnel.ProcessPaths) > 0 {
			procRule["process_path"] = in.SplitTunnel.ProcessPaths
		}
		if in.SplitTunnel.Mode == SplitTunnelExclude {
			procRule["outbound"] = "direct"
		} else {
			procRule["invert"] = true
			procRule["outbound"] = "direct"
		}
		rules = append(rules, procRule)
	}

	// 4. skip-proxy entries from [General] go DIRECT
	if len(in.Merged.General.SkipProxy) > 0 {
		var skipCIDRs, skipSuffixes, skipDomains []string
		for _, item := range in.Merged.General.SkipProxy {
			if _, err := netip.ParsePrefix(item); err == nil {
				skipCIDRs = append(skipCIDRs, item)
			} else if strings.HasPrefix(item, "*.") {
				skipSuffixes = append(skipSuffixes, strings.TrimPrefix(item, "*."))
			} else if item != "" {
				skipDomains = append(skipDomains, item)
			}
		}
		if len(skipCIDRs) > 0 {
			rules = append(rules, map[string]any{"ip_cidr": skipCIDRs, "outbound": "direct"})
		}
		if len(skipSuffixes) > 0 {
			rules = append(rules, map[string]any{"domain_suffix": skipSuffixes, "outbound": "direct"})
			dnsSpecs = append(dnsSpecs, dnsRuleSpec{domainSuffixes: skipSuffixes, policy: confparser.PolicyDIRECT})
		}
		if len(skipDomains) > 0 {
			rules = append(rules, map[string]any{"domain": skipDomains, "outbound": "direct"})
			dnsSpecs = append(dnsSpecs, dnsRuleSpec{domains: skipDomains, policy: confparser.PolicyDIRECT})
		}
	}

	// 5. Convert merged [Rule] list preserving strict evaluation order (Modules first, then Base).
	for _, r := range in.Merged.Rules {
		action, outbound := policyToSingBox(r.Policy)
		entry := map[string]any{}
		if action != "" {
			entry["action"] = action
		} else {
			entry["outbound"] = outbound
		}

		switch r.Type {
		case confparser.RuleDomain:
			entry["domain"] = []string{r.Value}
			dnsSpecs = append(dnsSpecs, dnsRuleSpec{domains: []string{r.Value}, policy: r.Policy})
		case confparser.RuleDomainSuffix:
			entry["domain_suffix"] = []string{r.Value}
			dnsSpecs = append(dnsSpecs, dnsRuleSpec{domainSuffixes: []string{r.Value}, policy: r.Policy})
		case confparser.RuleDomainKeyword:
			entry["domain_keyword"] = []string{r.Value}
			dnsSpecs = append(dnsSpecs, dnsRuleSpec{domainKeywords: []string{r.Value}, policy: r.Policy})
		case confparser.RuleIPCIDR, confparser.RuleIPCIDR6:
			entry["ip_cidr"] = []string{r.Value}
		case confparser.RuleProcessName:
			if in.AndroidMode {
				entry["package_name"] = []string{r.Value}
			} else {
				entry["process_name"] = []string{r.Value}
			}
		case confparser.RuleRuleSet:
			tag := ruleset.CacheKey(r.Value)
			localPath := in.RuleSetPaths[r.Value]
			if localPath == "" {
				if in.StrictRuleSets && (r.Policy == confparser.PolicyPROXY || r.Policy == confparser.PolicyREJECT) {
					return nil, nil, nil, fmt.Errorf("обязательный RULE-SET не загружен в кэш: %s (переключитесь в режим PROXY для загрузки или повторите обновление)", r.Value)
				}
				warnings = append(warnings, fmt.Sprintf("rule-set not cached yet: %s", r.Value))
				continue
			}
			if !seenRS[tag] {
				seenRS[tag] = true
				ruleSets = append(ruleSets, map[string]any{
					"tag":    tag,
					"type":   "local",
					"format": formatForPath(localPath),
					"path":   localPath,
				})
			}
			entry["rule_set"] = []string{tag}
			if !r.NoResolve {
				dnsSpecs = append(dnsSpecs, dnsRuleSpec{ruleSetTags: []string{tag}, policy: r.Policy})
			}
		case confparser.RuleGeoIP:
			cc := strings.ToUpper(r.Value)
			tag := "geoip-" + strings.ToLower(cc)
			localPath := in.GeoIPRuleSetPaths[cc]
			if localPath == "" {
				if in.StrictRuleSets && (r.Policy == confparser.PolicyPROXY || r.Policy == confparser.PolicyREJECT) {
					return nil, nil, nil, fmt.Errorf("база GeoIP для %s не подготовлена (обновите базы GeoIP или переключитесь в режим PROXY)", cc)
				}
				warnings = append(warnings, fmt.Sprintf("GeoIP MMDB rule-set for %s not prepared yet", cc))
				continue
			}
			if !seenRS[tag] {
				seenRS[tag] = true
				ruleSets = append(ruleSets, map[string]any{
					"tag":    tag,
					"type":   "local",
					"format": formatForPath(localPath),
					"path":   localPath,
				})
			}
			entry["rule_set"] = []string{tag}
		case confparser.RuleIPASN:
			asn := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(r.Value)), "AS")
			tag := "asn-" + asn
			localPath := in.ASNRuleSetPaths[asn]
			if localPath == "" {
				if in.StrictRuleSets && (r.Policy == confparser.PolicyPROXY || r.Policy == confparser.PolicyREJECT) {
					return nil, nil, nil, fmt.Errorf("база GeoIP ASN для AS%s не подготовлена (обновите базы GeoIP или переключитесь в режим PROXY)", asn)
				}
				warnings = append(warnings, fmt.Sprintf("GeoIP ASN rule-set for AS%s not prepared yet", asn))
				continue
			}
			if !seenRS[tag] {
				seenRS[tag] = true
				ruleSets = append(ruleSets, map[string]any{
					"tag":    tag,
					"type":   "local",
					"format": formatForPath(localPath),
					"path":   localPath,
				})
			}
			entry["rule_set"] = []string{tag}
		default:
			warnings = append(warnings, fmt.Sprintf("skipped unsupported rule %s", r.Type))
			continue
		}

		rules = append(rules, entry)
	}

	finalOutbound := "direct"
	switch in.Merged.Final.Policy {
	case confparser.PolicyPROXY:
		finalOutbound = "proxy"
	case confparser.PolicyDIRECT, "":
		finalOutbound = "direct"
	case confparser.PolicyREJECT:
		// H06: Explicitly block unmatched traffic instead of falling back to direct.
		rules = append(rules, map[string]any{"action": "reject"})
		finalOutbound = "direct"
	default:
		return nil, nil, nil, fmt.Errorf("неподдерживаемая итоговая политика FINAL: %q", in.Merged.Final.Policy)
	}

	defaultResolver := "dns-bootstrap"
	if in.AndroidMode {
		if _, err := netip.ParseAddr(strings.TrimSpace(in.SystemDNSServer)); err == nil {
			defaultResolver = "dns-local"
		}
	} else if in.RoutingMode == RoutingModeProxy || in.RoutingMode == RoutingModeDirect {
		defaultResolver = "dns-local"
	}

	route := map[string]any{
		"auto_detect_interface":   true,
		"default_domain_resolver": defaultResolver,
		"rules":                   rules,
		"final":                   finalOutbound,
	}
	if len(ruleSets) > 0 {
		route["rule_set"] = ruleSets
	}
	return route, warnings, dnsSpecs, nil
}

func isLoopbackAddr(addr string) bool {
	s := strings.TrimSpace(addr)
	if s == "" {
		return false
	}
	host := s
	if idx := strings.LastIndex(s, ":"); idx > 0 && !strings.HasSuffix(s, "]") {
		host = s[:idx]
	}
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func policyToSingBox(p confparser.Policy) (action string, outbound string) {
	switch p {
	case confparser.PolicyDIRECT:
		return "", "direct"
	case confparser.PolicyREJECT:
		return "reject", ""
	default:
		return "", "proxy"
	}
}

func formatForPath(p string) string {
	if strings.HasSuffix(strings.ToLower(p), ".srs") {
		return "binary"
	}
	return "source"
}

func buildSingBoxOutbound(n *subparser.Node, allowInsecureGlobal bool) (map[string]any, error) {
	switch n.Protocol {
	case subparser.ProtocolVLESS:
		out := map[string]any{
			"type":        "vless",
			"tag":         "proxy",
			"server":      n.Server,
			"server_port": n.Port,
			"uuid":        n.UUID,
		}
		if n.Flow != "" {
			out["flow"] = n.Flow
		}
		if n.TLS.Enabled {
			out["tls"] = buildSingBoxTLS(n.TLS, n.Server, true, allowInsecureGlobal)
		}
		if tr := buildSingBoxTransport(n.Transport); tr != nil {
			out["transport"] = tr
		}
		return out, nil

	case subparser.ProtocolHysteria2:
		// QUIC/Hysteria2 in sing-box does NOT support uTLS (allowUTLS = false).
		out := map[string]any{
			"type":        "hysteria2",
			"tag":         "proxy",
			"server":      n.Server,
			"server_port": n.Port,
			"password":    n.Password,
			"tls":         buildSingBoxTLS(n.TLS, n.Server, false, allowInsecureGlobal),
		}
		if n.Hysteria2 != nil {
			if n.Hysteria2.UpMbps > 0 {
				out["up_mbps"] = n.Hysteria2.UpMbps
			}
			if n.Hysteria2.DownMbps > 0 {
				out["down_mbps"] = n.Hysteria2.DownMbps
			}
			if n.Hysteria2.ObfsType != "" {
				out["obfs"] = map[string]any{
					"type":     n.Hysteria2.ObfsType,
					"password": n.Hysteria2.ObfsPassword,
				}
			}
		}
		return out, nil

	case subparser.ProtocolNaive:
		if n.Naive == nil {
			return nil, fmt.Errorf("missing naive config")
		}
		// Naive outbound in sing-box (with_naive_outbound + cronet-go via libcronet.dll).
		// Omit tls.alpn and utls because Cronet manages browser-native TLS/H2/H3 itself.
		tlsCfg := map[string]any{
			"enabled":     true,
			"server_name": n.TLS.ServerName,
		}
		if n.TLS.Insecure || allowInsecureGlobal {
			tlsCfg["insecure"] = true
		}
		out := map[string]any{
			"type":        "naive",
			"tag":         "proxy",
			"server":      n.Server,
			"server_port": n.Port,
			"username":    n.Naive.Username,
			"password":    n.Naive.Password,
			"tls":         tlsCfg,
		}
		if n.Naive.Network == "quic" {
			out["quic"] = true
		}
		if n.Naive.InsecureConcurrency > 0 {
			out["insecure_concurrency"] = n.Naive.InsecureConcurrency
		}
		if len(n.Naive.ExtraHeaders) > 0 {
			out["extra_headers"] = n.Naive.ExtraHeaders
		}
		return out, nil

	case subparser.ProtocolTrojan:
		out := map[string]any{
			"type":        "trojan",
			"tag":         "proxy",
			"server":      n.Server,
			"server_port": n.Port,
			"password":    n.Password,
			"tls":         buildSingBoxTLS(n.TLS, n.Server, true, allowInsecureGlobal),
		}
		if tr := buildSingBoxTransport(n.Transport); tr != nil {
			out["transport"] = tr
		}
		return out, nil

	case subparser.ProtocolVMess:
		out := map[string]any{
			"type":        "vmess",
			"tag":         "proxy",
			"server":      n.Server,
			"server_port": n.Port,
			"uuid":        n.UUID,
			"security":    n.Method,
			"alter_id":    n.AlterID,
		}
		if n.TLS.Enabled {
			out["tls"] = buildSingBoxTLS(n.TLS, n.Server, true, allowInsecureGlobal)
		}
		if tr := buildSingBoxTransport(n.Transport); tr != nil {
			out["transport"] = tr
		}
		return out, nil

	case subparser.ProtocolShadowsocks:
		return map[string]any{
			"type":        "shadowsocks",
			"tag":         "proxy",
			"server":      n.Server,
			"server_port": n.Port,
			"method":      n.Method,
			"password":    n.Password,
		}, nil

	case subparser.ProtocolTUIC:
		return map[string]any{
			"type":               "tuic",
			"tag":                "proxy",
			"server":             n.Server,
			"server_port":        n.Port,
			"uuid":               n.UUID,
			"password":           n.Password,
			"congestion_control": n.Congestion,
			"udp_relay_mode":     n.UDPRelay,
			"tls":                buildSingBoxTLS(n.TLS, n.Server, false, allowInsecureGlobal),
		}, nil

	default:
		return nil, fmt.Errorf("unsupported sing-box outbound protocol: %s", n.Protocol)
	}
}

func buildSingBoxTLS(t subparser.TLSConfig, fallbackServer string, allowUTLS bool, allowInsecureGlobal bool) map[string]any {
	sni := t.ServerName
	if sni == "" {
		sni = fallbackServer
	}
	tlsObj := map[string]any{
		"enabled":     true,
		"server_name": sni,
	}
	if len(t.ALPN) > 0 {
		tlsObj["alpn"] = t.ALPN
	}
	if t.Insecure || allowInsecureGlobal {
		tlsObj["insecure"] = true
	}
	if allowUTLS && t.Fingerprint != "" {
		tlsObj["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": t.Fingerprint,
		}
	}
	if t.Security == "reality" {
		tlsObj["reality"] = map[string]any{
			"enabled":    true,
			"public_key": t.PublicKey,
			"short_id":   t.ShortID,
		}
	}
	return tlsObj
}

func buildSingBoxTransport(tr subparser.TransportConfig) map[string]any {
	switch tr.Type {
	case "ws":
		obj := map[string]any{"type": "ws", "path": tr.Path}
		if tr.Host != "" {
			obj["headers"] = map[string]any{"Host": tr.Host}
		}
		return obj
	case "grpc":
		return map[string]any{"type": "grpc", "service_name": tr.ServiceName}
	case "httpupgrade":
		obj := map[string]any{"type": "httpupgrade", "path": tr.Path}
		if tr.Host != "" {
			obj["host"] = tr.Host
		}
		return obj
	default:
		return nil
	}
}

// buildXrayConfig builds a minimal in-process Xray-core configuration for VLESS+XHTTP+ECH.
func buildXrayConfig(n *subparser.Node, socksPort uint16, socksUser, socksPass string, serverIPs []string, debugMode bool, allowInsecureGlobal bool) (map[string]any, error) {
	if n.Protocol != subparser.ProtocolVLESS {
		return nil, fmt.Errorf("xray bridge currently supports VLESS, got %s", n.Protocol)
	}

	// Dial resolved server IPv4 directly so Xray never deadlocks on TUN DNS,
	// while preserving the real domain in TLS SNI and XHTTP Host headers.
	dialAddr := n.Server
	for _, rawIP := range serverIPs {
		if addr, err := netip.ParseAddr(rawIP); err == nil && addr.Is4() {
			dialAddr = addr.String()
			break
		}
	}

	sni := n.TLS.ServerName
	if sni == "" {
		sni = n.Server
	}
	httpHost := n.Transport.Host
	if httpHost == "" {
		httpHost = sni
	}

	trType := strings.ToLower(strings.TrimSpace(n.Transport.Type))
	if trType == "" || trType == "tcp" {
		trType = "raw"
	}

	streamSettings := map[string]any{
		"network":  trType,
		"security": n.TLS.Security,
	}

	switch trType {
	case "xhttp":
		xhttp := map[string]any{
			"path": n.Transport.Path,
			"host": httpHost,
		}
		if n.Transport.Mode != "" {
			xhttp["mode"] = n.Transport.Mode
		}
		if len(n.Transport.Extra) > 0 || n.Transport.XPaddingBytes != "" {
			extra := map[string]any{}
			for k, v := range n.Transport.Extra {
				extra[k] = v
			}
			if n.Transport.XPaddingBytes != "" {
				if _, ok := extra["xPaddingBytes"]; !ok {
					extra["xPaddingBytes"] = n.Transport.XPaddingBytes
				}
			}
			if _, hasXmux := extra["xmux"]; !hasXmux {
				// Multiplex concurrent streams over 1-2 HTTP/2 connections instead of Xray's
				// default maxConcurrency=1 (which opens dozens of simultaneous TCP+TLS handshakes).
				extra["xmux"] = map[string]any{
					"maxConcurrency":   "16-32",
					"hMaxRequestTimes": "600-900",
					"hMaxReusableSecs": "1800-3000",
				}
			}
			xhttp["extra"] = extra
		} else {
			xhttp["extra"] = map[string]any{
				"xmux": map[string]any{
					"maxConcurrency":   "16-32",
					"hMaxRequestTimes": "600-900",
					"hMaxReusableSecs": "1800-3000",
				},
			}
		}
		streamSettings["xhttpSettings"] = xhttp
	case "ws":
		ws := map[string]any{"path": n.Transport.Path}
		if n.Transport.Host != "" {
			ws["host"] = n.Transport.Host
		}
		streamSettings["wsSettings"] = ws
	case "grpc":
		streamSettings["grpcSettings"] = map[string]any{
			"serviceName": n.Transport.ServiceName,
		}
	case "httpupgrade":
		hu := map[string]any{"path": n.Transport.Path}
		if n.Transport.Host != "" {
			hu["host"] = n.Transport.Host
		}
		streamSettings["httpupgradeSettings"] = hu
	}

	if len(n.Transport.FinalMask) > 0 {
		streamSettings["finalmask"] = n.Transport.FinalMask
	}

	if n.TLS.Security == "tls" {
		tlsSettings := map[string]any{
			"serverName":    sni,
			"allowInsecure": n.TLS.Insecure || allowInsecureGlobal,
		}
		if len(n.TLS.ALPN) > 0 {
			tlsSettings["alpn"] = n.TLS.ALPN
		}
		if n.TLS.PinnedCertSHA256 != "" {
			tlsSettings["pinnedPeerCertSha256"] = n.TLS.PinnedCertSHA256
		}
		if n.TLS.VerifyPeerCertByName != "" {
			tlsSettings["verifyPeerCertByName"] = n.TLS.VerifyPeerCertByName
		}
		fp := normalizeXrayFingerprint(n.TLS.Fingerprint, n.TLS.ECHConfigList != "")
		if fp != "" {
			tlsSettings["fingerprint"] = fp
		}
		if n.TLS.ECHConfigList != "" {
			tlsSettings["echConfigList"] = n.TLS.ECHConfigList
		}
		streamSettings["tlsSettings"] = tlsSettings
	} else if n.TLS.Security == "reality" {
		streamSettings["realitySettings"] = map[string]any{
			"serverName":  sni,
			"fingerprint": n.TLS.Fingerprint,
			"publicKey":   n.TLS.PublicKey,
			"shortId":     n.TLS.ShortID,
			"spiderX":     n.TLS.SpiderX,
		}
	}

	// Keep Xray at "warning" level so warnings/errors are captured in the dedicated Xray log buffer
	// without flooding CPU/mutexes with 400+ per-packet UDP debug messages per second.
	xrayLogLevel := "warning"
	_ = debugMode

	socksSettings := map[string]any{
		"udp": true,
	}
	if socksUser != "" || socksPass != "" {
		socksSettings["auth"] = "password"
		socksSettings["accounts"] = []any{
			map[string]any{
				"user": socksUser,
				"pass": socksPass,
			},
		}
	}

	return map[string]any{
		"log": map[string]any{
			"access":   "none",
			"loglevel": xrayLogLevel,
		},
		"inbounds": []any{
			map[string]any{
				"tag":      "xray-bridge-in",
				"listen":   "127.0.0.1",
				"port":     socksPort,
				"protocol": "socks",
				"settings": socksSettings,
			},
		},
		"outbounds": []any{
			map[string]any{
				"tag":      "xray-proxy",
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []any{
						map[string]any{
							"address": dialAddr,
							"port":    n.Port,
							"users": []any{
								map[string]any{
									"id":         n.UUID,
									"encryption": n.Encryption,
									"flow":       n.Flow,
								},
							},
						},
					},
				},
				"streamSettings": streamSettings,
			},
		},
	}, nil
}

// normalizeXrayFingerprint ensures that when ECH is enabled, the selected uTLS
// fingerprint preset includes an EncryptedClientHello extension AND fits in a single
// TCP packet (avoiding PQ X25519MLKEM768 ClientHello >1460B fragmentation that
// TSPU/DPI and low-MTU links drop with WSAETIMEDOUT).
func normalizeXrayFingerprint(fp string, hasECH bool) string {
	norm := strings.ToLower(strings.TrimSpace(fp))
	if !hasECH {
		return norm
	}
	switch norm {
	case "hellochrome_120", "hellofirefox_120", "hellogolang":
		return norm
	case "firefox", "hellofirefox_auto":
		return "hellofirefox_120"
	default:
		if strings.Contains(norm, "firefox") {
			return "hellofirefox_120"
		}
		// HelloChrome_120 supports real BoringGREASEECH with classical X25519 (~600B single-packet ClientHello).
		return "hellochrome_120"
	}
}
