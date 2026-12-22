package compiler

import "github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"

// AndroidLocalPlan uses the system's underlying DNS and routes to the
// original destination IP. Inspect TLS and QUIC handshakes only on the supported ports.
// There is deliberately no proxy, user routing profile or remote resolver.
func AndroidLocalPlan(videoTCP bool) map[string]any {
	tun := buildTunInbound("neeo-local", 9000, confparser.GeneralConfig{IPv6: true}, nil, true, SplitTunnelConfig{})
	tun["dns_mode"] = "disabled"
	plan := map[string]any{
		"log":       map[string]any{"level": "info"},
		"inbounds":  []any{tun},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route": map[string]any{
			"auto_detect_interface": true, "final": "direct",
			"rules": []any{
				map[string]any{"network": "tcp", "port": []int{443, 2053, 2083, 2087, 2096, 8443}, "action": "sniff", "sniffer": []string{"tls"}, "timeout": "500ms"},
				map[string]any{"network": "udp", "port": 443, "action": "sniff", "sniffer": []string{"quic"}, "timeout": "500ms"},
			},
		},
	}
	if videoTCP {
		// After sniffing, let the player retry over HTTPS. Leave unknown UDP alone.
		route := plan["route"].(map[string]any)
		route["rules"] = append(route["rules"].([]any), map[string]any{
			"network": "udp", "port": 443, "protocol": "quic",
			"domain_suffix": []string{"googlevideo.com"}, "action": "reject",
		})
	}
	return plan
}
