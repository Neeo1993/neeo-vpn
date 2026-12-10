//go:build with_core_runtime

package engine

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	xrayproxyman "github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/main/distro/all"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

func TestRuntimeSchemaValidation_AllProtocolsAndConf(t *testing.T) {
	base, err := confparser.Parse(`[General]
bypass-system = true
ipv6 = false
dns-direct-system = true
dns-server = https://dns.adguard-dns.com/dns-query,https://9.9.9.9/dns-query
fallback-dns-server = 1.1.1.1,8.8.8.8
skip-proxy = 192.168.0.0/16,*.local,vpn.ads-soft.ru
tun-excluded-routes = 100.64.0.0/10,127.0.0.0/8,192.168.0.0/16
mtu = 1420

[Rule]
DOMAIN-SUFFIX,battle.net,DIRECT
RULE-SET,https://example.org/test.list,PROXY
GEOIP,RU,DIRECT
FINAL,DIRECT
`, "base")
	if err != nil {
		t.Fatalf("parse base conf: %v", err)
	}
	merged := confparser.Merge(base, nil)

	uris := map[string]string{
		"VLESS_XHTTP_ECH":       `vless://00000000-0000-4000-8000-000000000001@nl.example.space:47841?alpn=h2%2Chttp%2F1.1&ech=QUdEK0RRQmNBQUFn&encryption=none&extra=%7B%22mode%22%3A%22packet-up%22%2C%22xPaddingBytes%22%3A%22100-1000%22%7D&fp=edge&mode=packet-up&path=%2Fnvapp%2Fapp.exe&security=tls&sni=nl.example.space&type=xhttp#VLESS`,
		"VLESS_TCP_REALITY_FM":  `vless://00000000-0000-4000-8000-000000000001@nl.example.space:443?encryption=none&flow=xtls-rprx-vision&fm=%7B%22tcp%22%3A%5B%7B%22type%22%3A%22fragment%22%2C%22settings%22%3A%7B%22length%22%3A%2210-20%22%2C%22packets%22%3A%22tlshello%22%2C%22interval%22%3A%2210-20%22%7D%7D%5D%7D&fp=firefox&pbk=uR0Y9XXnLCHMDvBV99JPvY1l-ftxzjZ8iRLc04SKyw4&security=reality&sni=nl.example.space&type=tcp#VLESS_FM`,
		"VLESS_XHTTP_TLS_FM":    `vless://00000000-0000-4000-8000-000000000001@nl.example.space:443?alpn=h2%2Chttp%2F1.1&encryption=none&fm=%7B%22tcp%22%3A%5B%7B%22type%22%3A%22fragment%22%2C%22settings%22%3A%7B%22length%22%3A%2210-20%22%2C%22packets%22%3A%22tlshello%22%2C%22interval%22%3A%2210-20%22%7D%7D%5D%7D&fp=edge&host=nl.example.space&mode=packet-up&path=%2Fapi%2Fv1%2Fsync%2F&security=tls&sni=nl.example.space&type=xhttp#XHTTP_FM`,
		"HYSTERIA2":             `hysteria2://testpassword123@nl.example.space:35487?alpn=h3&fp=edge&security=tls&sni=nl.example.space#HYSTERIA`,
		"VLESS_VISION":          `vless://00000000-0000-4000-8000-000000000001@nl.example.space:15546?alpn=h2%2Chttp%2F1.1&encryption=none&flow=xtls-rprx-vision&fp=edge&security=tls&sni=nl.example.space&type=tcp#VLESS%20TCP`,
		"NAIVE_H2":              `naive+https://alice:secret@naive.example.space:443?sni=naive.example.space#NaiveH2`,
		"NAIVE_QUIC":            `naive+quic://alice:secret@naive.example.space:443?sni=naive.example.space#NaiveQUIC`,
	}

	ctx := include.Context(context.Background())

	for name, uri := range uris {
		t.Run(name, func(t *testing.T) {
			node, err := subparser.ParseNodeURI(uri)
			if err != nil {
				t.Fatalf("ParseNodeURI: %v", err)
			}
			plan, err := compiler.Compile(compiler.CompileInput{
				ActiveNode: node,
				Merged:     merged,
				RuleSetPaths: map[string]string{
					"https://example.org/test.list": "/tmp/test.json",
				},
				GeoIPRuleSetPaths: map[string]string{
					"RU": "/tmp/geoip_ru.json",
				},
				XrayBridgePort: 18080,
				ClashAPIAddr:   "127.0.0.1:9090",
			})
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}

			sbBytes, err := json.Marshal(plan.SingBoxConfig)
			if err != nil {
				t.Fatalf("marshal sing-box: %v", err)
			}
			if _, err := sjson.UnmarshalExtendedContext[option.Options](ctx, sbBytes); err != nil {
				t.Fatalf("sing-box strict schema validation FAILED for %s: %v\nJSON:\n%s", name, err, string(sbBytes))
			}

			if plan.RequiresXray {
				xrBytes, err := json.Marshal(plan.XrayConfig)
				if err != nil {
					t.Fatalf("marshal xray: %v", err)
				}
				if _, err := loadXrayConfig(xrBytes); err != nil {
					t.Fatalf("xray-core strict schema validation FAILED for %s: %v\nJSON:\n%s", name, err, string(xrBytes))
				}
			}
		})
	}
}

func TestLoadXrayConfig_AllowInsecureAppliesOnProtobuf(t *testing.T) {
	node, err := subparser.ParseNodeURI(
		`vless://00000000-0000-4000-8000-000000000001@cdn.example.org:443?security=tls&type=xhttp&sni=cdn.example.org&allowInsecure=1#CDN`,
	)
	if err != nil {
		t.Fatalf("ParseNodeURI: %v", err)
	}
	plan, err := compiler.Compile(compiler.CompileInput{
		ActiveNode:     node,
		RoutingMode:    compiler.RoutingModeProxy,
		XrayBridgePort: 18080,
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	xrBytes, err := json.Marshal(plan.XrayConfig)
	if err != nil {
		t.Fatalf("marshal xray: %v", err)
	}
	cfg, err := loadXrayConfig(xrBytes)
	if err != nil {
		t.Fatalf("loadXrayConfig failed for allowInsecure=true: %v", err)
	}
	if len(cfg.Outbound) == 0 || cfg.Outbound[0].SenderSettings == nil {
		t.Fatalf("expected compiled outbound with SenderSettings")
	}
	rawSender, err := cfg.Outbound[0].SenderSettings.GetInstance()
	if err != nil {
		t.Fatalf("SenderSettings.GetInstance: %v", err)
	}
	senderCfg := rawSender.(*xrayproxyman.SenderConfig)
	rawSec, err := senderCfg.StreamSettings.SecuritySettings[0].GetInstance()
	if err != nil {
		t.Fatalf("SecuritySettings.GetInstance: %v", err)
	}
	tlsCfg := rawSec.(*xraytls.Config)
	if !tlsCfg.AllowInsecure {
		t.Fatalf("expected protobuf tls.Config.AllowInsecure == true")
	}
}
