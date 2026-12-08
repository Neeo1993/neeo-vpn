package subparser

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
)

func TestParseSubscription_RealWorldFormats(t *testing.T) {
	lines := []string{
		`vless://00000000-0000-4000-8000-000000000001@nl.example.space:47841?alpn=h2%2Chttp%2F1.1&ech=QUdEK0RRQmNBQUFn&encryption=none&extra=%7B%22mode%22%3A%22packet-up%22%2C%22xPaddingBytes%22%3A%22100-1000%22%7D&fp=edge&host=&mode=packet-up&path=%2Fnvapp%2Fclient%2Fapp.exe&security=tls&sni=nl.example.space&type=xhttp&x_padding_bytes=100-1000#VLESS`,
		`hysteria2://testpassword123@nl.example.space:35487?alpn=h3&fp=edge&security=tls&sni=nl.example.space#HYSTERIA`,
		`vless://00000000-0000-4000-8000-000000000001@nl.example.space:15546?alpn=h2%2Chttp%2F1.1&encryption=none&flow=xtls-rprx-vision&fp=edge&security=tls&sni=nl.example.space&type=tcp#VLESS%20TCP`,
		`naive+https://alice:secretpass@naive.example.space:443?padding=1&sni=naive.example.space#Naive%20H2`,
		`naive+quic://alice:secretpass@naive.example.space:443?padding=true#Naive%20QUIC`,
	}
	payload := base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))

	headers := http.Header{}
	headers.Set("Profile-Update-Interval", "12")
	headers.Set("Subscription-Userinfo", "upload=1024; download=2048; total=10737418240; expire=1893456000")
	headers.Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte("Netherlands Root")))

	sub, err := ParseSubscription(headers, []byte(payload))
	if err != nil {
		t.Fatalf("ParseSubscription failed: %v", err)
	}

	if sub.Title != "Netherlands Root" {
		t.Errorf("unexpected title: %q", sub.Title)
	}
	if sub.UpdateIntervalHours != 12 {
		t.Errorf("expected update interval 12, got %d", sub.UpdateIntervalHours)
	}
	if sub.UserInfo.Upload != 1024 || sub.UserInfo.Download != 2048 || sub.UserInfo.Total != 10737418240 {
		t.Errorf("unexpected userinfo: %+v", sub.UserInfo)
	}
	if len(sub.Nodes) != 5 {
		t.Fatalf("expected 5 nodes, got %d (warnings: %v)", len(sub.Nodes), sub.Warnings)
	}

	// Node 0: VLESS + XHTTP + ECH -> must require Xray bridge
	n0 := sub.Nodes[0]
	if n0.Protocol != ProtocolVLESS || n0.Transport.Type != "xhttp" || !n0.RequiresXray {
		t.Errorf("expected VLESS XHTTP requiring Xray, got %+v", n0)
	}
	if n0.Transport.Mode != "packet-up" || n0.Transport.XPaddingBytes != "100-1000" {
		t.Errorf("unexpected XHTTP transport: %+v", n0.Transport)
	}
	if n0.TLS.ECHConfigList == "" || n0.TLS.Fingerprint != "edge" {
		t.Errorf("unexpected TLS config: %+v", n0.TLS)
	}

	// Node 1: Hysteria2 -> direct in sing-box
	n1 := sub.Nodes[1]
	if n1.Protocol != ProtocolHysteria2 || n1.RequiresXray || n1.Hysteria2 == nil || n1.Hysteria2.Password != "testpassword123" {
		t.Errorf("unexpected Hysteria2 node: %+v", n1)
	}

	// Node 2: VLESS Vision -> direct in sing-box
	n2 := sub.Nodes[2]
	if n2.Protocol != ProtocolVLESS || n2.Flow != "xtls-rprx-vision" || n2.RequiresXray || n2.Name != "VLESS TCP" {
		t.Errorf("unexpected VLESS TCP node: %+v", n2)
	}

	// Node 3 & 4: NaiveProxy H2 & QUIC
	n3 := sub.Nodes[3]
	if n3.Protocol != ProtocolNaive || n3.Naive == nil || n3.Naive.Network != "h2" || n3.Naive.Username != "alice" || n3.Naive.Password != "secretpass" || !n3.Naive.Padding {
		t.Errorf("unexpected Naive H2 node: %+v", n3)
	}
	n4 := sub.Nodes[4]
	if n4.Protocol != ProtocolNaive || n4.Naive == nil || n4.Naive.Network != "quic" {
		t.Errorf("unexpected Naive QUIC node: %+v", n4)
	}
}
