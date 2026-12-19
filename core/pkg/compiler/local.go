package compiler

import "github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"

// AndroidLocalPlan uses the system's underlying DNS and routes to the
// original destination IP. Only TCP 443 needs a TLS server name lookup.
// There is deliberately no proxy, user routing profile or remote resolver.
func AndroidLocalPlan() map[string]any {
	tun := buildTunInbound("neeo-local", 9000, confparser.GeneralConfig{IPv6: true}, nil, true, SplitTunnelConfig{})
	tun["dns_mode"] = "disabled"
	return map[string]any{
		"log":       map[string]any{"level": "info"},
		"inbounds":  []any{tun},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route": map[string]any{
			"auto_detect_interface": true, "final": "direct",
			"rules": []any{map[string]any{"network": "tcp", "port": 443, "action": "sniff", "sniffer": []string{"tls"}, "timeout": "500ms"}},
		},
	}
}
