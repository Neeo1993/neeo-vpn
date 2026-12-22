package tvpair

import (
	"net/netip"
	"strings"
	"testing"
)

func TestTransfer(t *testing.T) {
	r, err := listen(netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	const raw = "https://example.org/sub?q=a+b"
	if strings.Contains(r.Code, raw) || Send(t.Context(), r.Code, raw) == nil {
		t.Fatal("loopback invitation accepted")
	}
	wrong := strings.Replace(r.Code, r.secret, strings.Repeat("x", len(r.secret)), 1)
	if send(t.Context(), wrong, raw, true) == nil || r.Received() != "" {
		t.Fatal("wrong code")
	}
	other, err := listen(netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	forged := r.Code[:strings.LastIndex(r.Code, ":")] + other.Code[strings.LastIndex(other.Code, ":"):]
	if send(t.Context(), forged, raw, true) == nil || r.Received() != "" {
		t.Fatal("wrong TLS certificate")
	}
	if err := send(t.Context(), r.Code, raw, true); err != nil || r.Received() != raw {
		t.Fatal("transfer failed", err)
	}
	select {
	case <-r.WaitReceived():
	default:
		t.Fatal("WaitReceived channel not closed after payload")
	}
	if send(t.Context(), r.Code, raw+"2", true) == nil || r.Received() != raw {
		t.Fatal("replay")
	}
	r.CloseListener()
	if r.Received() != raw {
		t.Fatal("Received lost after CloseListener")
	}
	if send(t.Context(), r.Code, raw+"3", true) == nil {
		t.Fatal("accepted after CloseListener")
	}
	r.Close()
	select {
	case <-r.Done():
	default:
		t.Fatal("Done channel not closed after Close")
	}
}

func TestRejectInvalidTransfer(t *testing.T) {
	for _, ip := range []string{"0.0.0.0", "127.0.0.1", "8.8.8.8", "::1", "localhost"} {
		if _, err := Listen(ip); err == nil {
			t.Fatal(ip)
		}
	}
	for _, raw := range []string{"https://", "vless://example.org", "https://example.org\nhttps://example.com", "http://u:p@example.org", "http://example.org/" + strings.Repeat("a", maxURL)} {
		if Host(raw) != "" {
			t.Fatal("unexpected subscription")
		}
	}
}

func TestManualTransfer(t *testing.T) {
	for _, scheme := range []string{"naive+https", "naive+quic", "http2", "trojan"} {
		t.Run(scheme, func(t *testing.T) {
			raw := scheme + "://demo:example%2Btest@example.invalid:443?padding=1#Living%20room"
			label, manual := Describe(raw)
			if !manual || (label != "NaiveProxy" && label != "TROJAN") {
				t.Fatal("unexpected preview")
			}
			receiver, err := listen(netip.MustParseAddr("127.0.0.1"))
			if err != nil {
				t.Fatal(err)
			}
			defer receiver.Close()
			if send(t.Context(), receiver.Code, raw, true) != nil || receiver.Received() != raw {
				t.Fatal("manual transfer failed")
			}
			if send(t.Context(), receiver.Code, "https://example.invalid", true) == nil {
				t.Fatal("replay accepted")
			}
		})
	}
	for _, raw := range []string{"file:///path", "naive+https://", "http://user:example@example.invalid", "naive+https://example.org\nhttps://example.invalid", "naive+https://example.org:0"} {
		if label, _ := Describe(raw); label != "" {
			t.Fatal("invalid source accepted")
		}
	}
}
