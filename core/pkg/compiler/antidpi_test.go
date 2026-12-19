package compiler

import (
	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
	"testing"
)

func TestAntiDPIScope(t *testing.T) {
	n := &subparser.Node{Protocol: subparser.ProtocolTrojan, Server: "vpn.example.org", Port: 443, TLS: subparser.TLSConfig{Enabled: true}}
	for _, tc := range []struct {
		mode    string
		android bool
		key     string
	}{{"record", false, "record_fragment"}, {"packet", false, "fragment"}, {"record", true, "record_fragment"}, {"packet", true, "fragment"}, {"auto", true, ""}, {"direct", false, ""}} {
		p, e := Compile(CompileInput{ActiveNode: n, Merged: &confparser.MergedConfig{}, RoutingMode: RoutingModeProxy, ProxyTLSMode: tc.mode, AndroidMode: tc.android})
		if e != nil {
			t.Fatal(e)
		}
		found := false
		for _, ob := range p.SingBoxConfig["outbounds"].([]any) {
			out := ob.(map[string]any)
			tls, _ := out["tls"].(map[string]any)
			if out["tag"] == "proxy" {
				found = true
			}
			for _, k := range []string{"record_fragment", "fragment"} {
				if (tls[k] == true) != (out["tag"] == "proxy" && tc.key == k) {
					t.Fatalf("scope %v, key %s", tc, k)
				}
			}
		}
		if !found {
			t.Fatal("missing proxy")
		}
	}
	for _, v := range []subparser.Protocol{subparser.ProtocolHysteria2, subparser.ProtocolTUIC, subparser.ProtocolNaive} {
		n.Protocol = v
		if SupportsTLSAssist(n) {
			t.Error(v)
		}
	}
	n.Protocol = subparser.ProtocolVLESS
	n.TLS.Security = "reality"
	if SupportsTLSAssist(n) {
		t.Fatal("reality")
	}
	n.TLS.Security = "tls"
	n.RequiresXray = true
	if SupportsTLSAssist(n) {
		t.Fatal("xray")
	}
}
