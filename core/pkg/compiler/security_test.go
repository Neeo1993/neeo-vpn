package compiler

import (
	"testing"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

func TestCompile_FinalRejectAddsRejectRule(t *testing.T) {
	node, err := subparser.ParseNodeURI("vless://00000000-0000-4000-8000-000000000001@example.com:443?security=tls&sni=example.com#Test")
	if err != nil {
		t.Fatalf("parse node: %v", err)
	}
	base, err := confparser.Parse("[Rule]\nDOMAIN,allowed.example,DIRECT\nFINAL,REJECT\n", "reject-test")
	if err != nil {
		t.Fatalf("parse conf: %v", err)
	}
	plan, err := Compile(CompileInput{
		ActiveNode: node,
		Merged:     confparser.Merge(base, nil),
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	route := plan.SingBoxConfig["route"].(map[string]any)
	rules := route["rules"].([]any)
	lastRule := rules[len(rules)-1].(map[string]any)
	if lastRule["action"] != "reject" {
		t.Fatalf("expected final catch-all reject rule for FINAL,REJECT, got %+v", lastRule)
	}
}

func TestCompile_StrictRuleSetsFailsClosedWhenMissing(t *testing.T) {
	node, _ := subparser.ParseNodeURI("vless://00000000-0000-4000-8000-000000000001@example.com:443?security=tls&sni=example.com#Test")
	base, _ := confparser.Parse("[Rule]\nRULE-SET,https://example.com/blocked.list,PROXY\nFINAL,DIRECT\n", "strict-test")
	_, err := Compile(CompileInput{
		ActiveNode:     node,
		Merged:         confparser.Merge(base, nil),
		StrictRuleSets: true,
	})
	if err == nil {
		t.Fatalf("expected StrictRuleSets to fail when required PROXY rule-set is missing")
	}
}

func TestCompile_ClashAPILoopbackAndSecret(t *testing.T) {
	node, _ := subparser.ParseNodeURI("vless://00000000-0000-4000-8000-000000000001@example.com:443?security=tls&sni=example.com#Test")
	if _, err := Compile(CompileInput{
		ActiveNode:   node,
		ClashAPIAddr: "0.0.0.0:9090",
	}); err == nil {
		t.Fatalf("expected non-loopback ClashAPIAddr to be rejected")
	}
	plan, err := Compile(CompileInput{
		ActiveNode:     node,
		ClashAPIAddr:   "127.0.0.1:9090",
		ClashAPISecret: "top-secret-token",
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	exp := plan.SingBoxConfig["experimental"].(map[string]any)
	clash := exp["clash_api"].(map[string]any)
	if clash["secret"] != "top-secret-token" {
		t.Fatalf("expected clash_api secret to be set, got %+v", clash)
	}
}

func TestCompile_XrayBridgeAuthCredentials(t *testing.T) {
	node, err := subparser.ParseNodeURI("vless://00000000-0000-4000-8000-000000000001@nl.example.space:443?mode=packet-up&path=%2Ftest&security=tls&sni=nl.example.space&type=xhttp#XHTTP")
	if err != nil {
		t.Fatalf("parse node: %v", err)
	}
	plan, err := Compile(CompileInput{
		ActiveNode:     node,
		XrayBridgePort: 19001,
		XrayBridgeUser: "bridge-user",
		XrayBridgePass: "bridge-pass",
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	outbounds := plan.SingBoxConfig["outbounds"].([]any)
	proxyOut := outbounds[0].(map[string]any)
	if proxyOut["username"] != "bridge-user" || proxyOut["password"] != "bridge-pass" {
		t.Fatalf("expected sing-box socks outbound credentials, got %+v", proxyOut)
	}
	inbounds := plan.XrayConfig["inbounds"].([]any)
	xrayIn := inbounds[0].(map[string]any)
	settings := xrayIn["settings"].(map[string]any)
	if settings["auth"] != "password" {
		t.Fatalf("expected xray socks inbound auth=password, got %+v", settings)
	}
}

func TestCompile_SplitTunnelIncludeRejectsEmpty(t *testing.T) {
	node, _ := subparser.ParseNodeURI("vless://00000000-0000-4000-8000-000000000001@example.com:443?security=tls&sni=example.com#Test")
	if _, err := Compile(CompileInput{
		ActiveNode:  node,
		AndroidMode: true,
		SplitTunnel: SplitTunnelConfig{
			Mode:         SplitTunnelInclude,
			ProcessNames: nil,
		},
	}); err == nil {
		t.Fatalf("expected SplitTunnelInclude with empty app list to fail closed")
	}
}
