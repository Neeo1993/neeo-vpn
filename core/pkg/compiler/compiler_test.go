package compiler

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

func TestCompileDestinationPorts(t *testing.T) {
	node, err := subparser.ParseNodeURI("vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?security=tls&type=tcp#demo")
	if err != nil {
		t.Fatal(err)
	}
	base, _ := confparser.Parse("[Rule]\nDST-PORT,3724,DIRECT\nDST-PORT,1119,DIRECT\nDST-PORT,6012,DIRECT\nFINAL,PROXY", "base")
	mod, _ := confparser.Parse("[Rule]\nDST-PORT,1119,REJECT\nDST-PORT,443,PROXY", "module:ports")
	merged := confparser.Merge(base, []*confparser.Module{{Name: "ports", Enabled: true, Config: mod}})
	want := []map[string]any{
		{"port": uint16(1119), "action": "reject"},
		{"port": uint16(443), "outbound": "proxy"},
		{"port": uint16(3724), "outbound": "direct"},
		{"port": uint16(1119), "outbound": "direct"},
		{"port": uint16(6012), "outbound": "direct"},
	}
	for _, android := range []bool{false, true} {
		for _, mode := range []RoutingMode{RoutingModeConfig, RoutingModeProxy, RoutingModeDirect} {
			plan, err := Compile(CompileInput{ActiveNode: node, Merged: merged, AndroidMode: android, RoutingMode: mode})
			if err != nil {
				t.Fatal(err)
			}
			route := plan.SingBoxConfig["route"].(map[string]any)
			var ports []map[string]any
			for _, raw := range route["rules"].([]any) {
				rule := raw.(map[string]any)
				if _, ok := rule["port"]; ok {
					ports = append(ports, rule)
				}
			}
			if mode == RoutingModeConfig {
				if len(plan.Warnings) != 0 || !reflect.DeepEqual(ports, want) || route["final"] != "proxy" {
					t.Errorf("android=%v: port rules=%v, warnings=%v, final=%v", android, ports, plan.Warnings, route["final"])
				}
			} else if len(ports) != 0 {
				t.Errorf("android=%v: unexpected .conf rules in %s: %v", android, mode, ports)
			}
		}
	}
	merged.Rules[0].Value = "65536"
	if _, err := Compile(CompileInput{ActiveNode: node, Merged: merged}); err == nil {
		t.Fatal("invalid port must not become an unconditional route")
	}
}

func TestCompile_VLESSXHTTPWithXrayBridgeAndModule(t *testing.T) {
	node, err := subparser.ParseNodeURI(
		`vless://00000000-0000-4000-8000-000000000001@nl.example.space:47841?alpn=h2%2Chttp%2F1.1&ech=QUdEK0RRQmNBQUFn&encryption=none&extra=%7B%22mode%22%3A%22packet-up%22%2C%22xPaddingBytes%22%3A%22100-1000%22%7D&fp=edge&mode=packet-up&path=%2Fnvapp%2Fapp.exe&security=tls&sni=nl.example.space&type=xhttp#VLESS`,
	)
	if err != nil {
		t.Fatalf("ParseNodeURI failed: %v", err)
	}

	base, _ := confparser.Parse(`[General]
mtu = 1420
dns-server = https://dns.adguard-dns.com/dns-query
fallback-dns-server = 1.1.1.1
[Rule]
DOMAIN-SUFFIX,battle.net,DIRECT
RULE-SET,https://example.org/telegram.list,PROXY
FINAL,DIRECT
`, "base")

	mod, _ := confparser.Parse(`[Rule]
DOMAIN-SUFFIX,custom-work.internal,DIRECT
`, "module:Work")

	merged := confparser.Merge(base, []*confparser.Module{
		{ID: "1", Name: "Work", Enabled: true, Priority: 1, Config: mod},
	})

	plan, err := Compile(CompileInput{
		ActiveNode: node,
		Merged:     merged,
		SplitTunnel: SplitTunnelConfig{
			Mode:         SplitTunnelExclude,
			ProcessNames: []string{"steam.exe"},
		},
		RuleSetPaths: map[string]string{
			"https://example.org/telegram.list": "/cache/rs_telegram.json",
		},
		XrayBridgePort: 18443,
		ClashAPIAddr:   "127.0.0.1:9090",
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	if !plan.RequiresXray || plan.XrayConfig == nil {
		t.Fatalf("expected Xray bridge config for VLESS+XHTTP")
	}

	// Verify fp=edge with ECH is automatically upgraded to single-packet ECH-capable "hellochrome_120" preset.
	outbounds := plan.XrayConfig["outbounds"].([]any)
	stream := outbounds[0].(map[string]any)["streamSettings"].(map[string]any)
	tlsSettings := stream["tlsSettings"].(map[string]any)
	if tlsSettings["fingerprint"] != "hellochrome_120" {
		t.Fatalf("expected ECH-compatible fingerprint 'hellochrome_120', got %v", tlsSettings["fingerprint"])
	}

	// Ensure both configs serialize cleanly to JSON.
	if _, err := json.Marshal(plan.SingBoxConfig); err != nil {
		t.Fatalf("SingBoxConfig marshal failed: %v", err)
	}
	if _, err := json.Marshal(plan.XrayConfig); err != nil {
		t.Fatalf("XrayConfig marshal failed: %v", err)
	}
}

func TestCompile_NaiveProxyDirectInSingBox(t *testing.T) {
	node, err := subparser.ParseNodeURI(`naive+quic://alice:pass123@naive.example.space:443?sni=naive.example.space#Naive`)
	if err != nil {
		t.Fatalf("ParseNodeURI failed: %v", err)
	}
	base, _ := confparser.Parse(`[General]
mtu = 1420
[Rule]
FINAL,PROXY
`, "base")

	plan, err := Compile(CompileInput{
		ActiveNode: node,
		Merged:     confparser.Merge(base, nil),
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if plan.RequiresXray || plan.XrayConfig != nil {
		t.Fatalf("NaiveProxy should run natively in sing-box without Xray bridge")
	}
}

func TestCompile_RoutingModesBypassConf(t *testing.T) {
	node, err := subparser.ParseNodeURI(`naive+https://alice:pass123@naive.example.space:443?sni=naive.example.space#Naive`)
	if err != nil {
		t.Fatalf("ParseNodeURI failed: %v", err)
	}
	base, _ := confparser.Parse(`[General]
mtu = 1420
[Rule]
DOMAIN-SUFFIX,custom-rule.example,DIRECT
FINAL,DIRECT
`, "base")
	merged := confparser.Merge(base, nil)

	proxyPlan, err := Compile(CompileInput{ActiveNode: node, RoutingMode: RoutingModeProxy, Merged: merged})
	if err != nil {
		t.Fatalf("Compile PROXY failed: %v", err)
	}
	routeProxy := proxyPlan.SingBoxConfig["route"].(map[string]any)
	if routeProxy["final"] != "proxy" {
		t.Fatalf("expected final=proxy in PROXY mode, got %v", routeProxy["final"])
	}

	directPlan, err := Compile(CompileInput{ActiveNode: node, RoutingMode: RoutingModeDirect, Merged: merged})
	if err != nil {
		t.Fatalf("Compile DIRECT failed: %v", err)
	}
	routeDirect := directPlan.SingBoxConfig["route"].(map[string]any)
	if routeDirect["final"] != "direct" {
		t.Fatalf("expected final=direct in DIRECT mode, got %v", routeDirect["final"])
	}
}

func TestCompile_AndroidMode(t *testing.T) {
	node, err := subparser.ParseNodeURI(`naive+https://alice:pass123@naive.example.space:443?sni=naive.example.space#Naive`)
	if err != nil {
		t.Fatalf("ParseNodeURI failed: %v", err)
	}
	base, _ := confparser.Parse(`[General]
mtu = 1420
dns-direct-system = true
[Rule]
PROCESS-NAME,ru.sberbankmobile,DIRECT
FINAL,PROXY
`, "base")

	plan, err := Compile(CompileInput{
		ActiveNode:      node,
		Merged:          confparser.Merge(base, nil),
		AndroidMode:     true,
		SystemDNSServer: "77.88.8.8",
		ClashAPIAddr:    "127.0.0.1:9090",
		CacheFilePath:   "/data/user/0/com.neeovpn.android/files/data/cache.db",
		SplitTunnel: SplitTunnelConfig{
			Mode:         SplitTunnelExclude,
			ProcessNames: []string{"com.whatsapp", "ru.sberbankmobile"},
		},
	})
	if err != nil {
		t.Fatalf("Compile AndroidMode failed: %v", err)
	}

	exp := plan.SingBoxConfig["experimental"].(map[string]any)
	cf := exp["cache_file"].(map[string]any)
	if cf["enabled"] != true || cf["path"] != "/data/user/0/com.neeovpn.android/files/data/cache.db" {
		t.Fatalf("expected writable cache_file path in experimental, got %#v", cf)
	}

	inbounds := plan.SingBoxConfig["inbounds"].([]any)
	tun := inbounds[0].(map[string]any)
	if tun["stack"] != "gvisor" {
		t.Fatalf("expected stack=gvisor on Android, got %v", tun["stack"])
	}
	if tun["mtu"] != 9000 {
		t.Fatalf("expected Android gVisor TUN MTU=9000, got %v", tun["mtu"])
	}
	excl, ok := tun["exclude_package"].([]string)
	if !ok || len(excl) != 2 || excl[0] != "com.whatsapp" {
		t.Fatalf("expected exclude_package on Android TUN, got %#v", tun["exclude_package"])
	}

	dnsCfg := plan.SingBoxConfig["dns"].(map[string]any)
	dnsServers := dnsCfg["servers"].([]any)
	localSrv := dnsServers[0].(map[string]any)
	if localSrv["type"] != "udp" || localSrv["server"] != "77.88.8.8" {
		t.Fatalf("expected Android dns-local UDP 77.88.8.8, got %#v", localSrv)
	}

	routeCfg := plan.SingBoxConfig["route"].(map[string]any)
	if routeCfg["default_domain_resolver"] != "dns-local" {
		t.Fatalf("expected default_domain_resolver=dns-local on Android with SystemDNSServer, got %v", routeCfg["default_domain_resolver"])
	}
	rules := routeCfg["rules"].([]any)
	foundPkgRule := false
	for _, r := range rules {
		m := r.(map[string]any)
		if _, hasWinProc := m["process_name"]; hasWinProc {
			t.Fatalf("unexpected Windows process_name rule in AndroidMode: %#v", m)
		}
		if pkgs, ok := m["package_name"].([]string); ok && len(pkgs) == 1 && pkgs[0] == "ru.sberbankmobile" {
			foundPkgRule = true
		}
	}
	if !foundPkgRule {
		t.Fatalf("expected PROCESS-NAME rule to map to package_name on Android")
	}
}

func TestCompile_ProxyModeUsesPresetAndCustomDNSAndNoIPCaching(t *testing.T) {
	node, err := subparser.ParseNodeURI(`vless://00000000-0000-4000-8000-000000000001@vpn.example.org:443?encryption=none&security=tls&sni=vpn.example.org&type=tcp#VLESS`)
	if err != nil {
		t.Fatalf("ParseNodeURI failed: %v", err)
	}

	// Default PROXY mode should use DefaultProxyDNSServers and keep original domain in outbound.server.
	plan, err := Compile(CompileInput{
		ActiveNode:  node,
		ServerIPs:   []string{"203.0.113.10"},
		RoutingMode: RoutingModeProxy,
	})
	if err != nil {
		t.Fatalf("Compile PROXY default failed: %v", err)
	}
	outbounds := plan.SingBoxConfig["outbounds"].([]any)
	proxyOut := outbounds[0].(map[string]any)
	if proxyOut["server"] != "vpn.example.org" {
		t.Fatalf("expected outbound server to remain domain vpn.example.org (no IP caching), got %v", proxyOut["server"])
	}
	dnsCfg := plan.SingBoxConfig["dns"].(map[string]any)
	if dnsCfg["final"] != "dns-remote-0" {
		t.Fatalf("expected dns.final=dns-remote-0 in PROXY mode, got %v", dnsCfg["final"])
	}
	servers := dnsCfg["servers"].([]any)
	foundAdguard := false
	foundQuad9 := false
	for _, s := range servers {
		m := s.(map[string]any)
		if m["server"] == "dns.adguard-dns.com" && m["detour"] == "proxy" && m["domain_resolver"] == "dns-local" {
			foundAdguard = true
		}
		if m["server"] == "9.9.9.9" && m["detour"] == "proxy" {
			foundQuad9 = true
		}
	}
	if !foundAdguard || !foundQuad9 {
		t.Fatalf("expected preset AdGuard + Quad9 DoH servers in PROXY mode, got %#v", servers)
	}
	routeCfg := plan.SingBoxConfig["route"].(map[string]any)
	if routeCfg["default_domain_resolver"] != "dns-local" {
		t.Fatalf("expected default_domain_resolver=dns-local in PROXY mode, got %v", routeCfg["default_domain_resolver"])
	}

	// Custom ProxyDNSServers override defaults.
	customPlan, err := Compile(CompileInput{
		ActiveNode:      node,
		RoutingMode:     RoutingModeProxy,
		ProxyDNSServers: []string{"https://dns.google/dns-query"},
	})
	if err != nil {
		t.Fatalf("Compile PROXY custom DNS failed: %v", err)
	}
	customServers := customPlan.SingBoxConfig["dns"].(map[string]any)["servers"].([]any)
	foundGoogle := false
	for _, s := range customServers {
		m := s.(map[string]any)
		if m["server"] == "dns.google" && m["detour"] == "proxy" {
			foundGoogle = true
		}
	}
	if !foundGoogle {
		t.Fatalf("expected custom ProxyDNSServers dns.google, got %#v", customServers)
	}
}

func TestCompile_ExtraTLSParamsAndGlobalAllowInsecure(t *testing.T) {
	// 1. URI with vcn + pcs + allow_insecure should pass through to Xray tlsSettings.
	xhttpNode, err := subparser.ParseNodeURI(
		`vless://00000000-0000-4000-8000-000000000001@cdn.example.org:443?security=tls&type=xhttp&sni=cdn.example.org&vcn=*.yccdn.cloud.yandex.net&pcs=deadbeef&allow_insecure=1#CDN`,
	)
	if err != nil {
		t.Fatalf("ParseNodeURI xhttp failed: %v", err)
	}
	if !xhttpNode.TLS.Insecure || xhttpNode.TLS.VerifyPeerCertByName != "*.yccdn.cloud.yandex.net" || xhttpNode.TLS.PinnedCertSHA256 != "deadbeef" {
		t.Fatalf("unexpected parsed TLS fields: %#v", xhttpNode.TLS)
	}
	plan, err := Compile(CompileInput{
		ActiveNode:  xhttpNode,
		RoutingMode: RoutingModeProxy,
	})
	if err != nil {
		t.Fatalf("Compile xhttp failed: %v", err)
	}
	outbounds := plan.XrayConfig["outbounds"].([]any)
	tlsCfg := outbounds[0].(map[string]any)["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
	if tlsCfg["allowInsecure"] != true {
		t.Fatalf("expected allowInsecure=true from allow_insecure=1, got %v", tlsCfg["allowInsecure"])
	}
	if tlsCfg["verifyPeerCertByName"] != "*.yccdn.cloud.yandex.net" {
		t.Fatalf("expected verifyPeerCertByName, got %v", tlsCfg["verifyPeerCertByName"])
	}
	if tlsCfg["pinnedPeerCertSha256"] != "deadbeef" {
		t.Fatalf("expected pinnedPeerCertSha256, got %v", tlsCfg["pinnedPeerCertSha256"])
	}

	// 2. Global AllowInsecureTLS opt-in should apply to both Xray and sing-box outbounds when URI has allowInsecure=false.
	strictNode, err := subparser.ParseNodeURI(
		`vless://00000000-0000-4000-8000-000000000001@cdn.example.org:443?security=tls&type=tcp&sni=cdn.example.org#Strict`,
	)
	if err != nil {
		t.Fatalf("ParseNodeURI strict failed: %v", err)
	}
	planOptIn, err := Compile(CompileInput{
		ActiveNode:       strictNode,
		RoutingMode:      RoutingModeProxy,
		AllowInsecureTLS: true,
	})
	if err != nil {
		t.Fatalf("Compile opt-in failed: %v", err)
	}
	sbTLS := planOptIn.SingBoxConfig["outbounds"].([]any)[0].(map[string]any)["tls"].(map[string]any)
	if sbTLS["insecure"] != true {
		t.Fatalf("expected sing-box tls.insecure=true when AllowInsecureTLS=true, got %#v", sbTLS)
	}
}
