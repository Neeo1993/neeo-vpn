package antidpi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/quic-go/http3"
)

func TestMobileHTTP3(t *testing.T) {
	tlsFixture := httptest.NewTLSServer(nil)
	defer tlsFixture.Close()
	pool := x509.NewCertPool()
	pool.AddCert(tlsFixture.Certificate())
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	h3 := http3.Server{TLSConfig: &tls.Config{Certificates: tlsFixture.TLS.Certificates}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 3 || r.TLS.ServerName != "example.com" || r.Host != "example.com" || r.Method != "HEAD" {
			t.Error("wrong HTTP/3 request")
		}
		w.WriteHeader(204)
	})}
	go h3.Serve(socket)
	defer h3.Close()
	for _, mode := range mobileQUIC {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			addr := socket.LocalAddr().String()
			cfg := &tls.Config{RootCAs: pool}
			if got := mobileHTTP3(ctx, "example.com", addr, mode, cfg); !got.OK || got.HTTP != 204 {
				t.Fatal(got)
			}
			if got := mobileHTTP3(ctx, "wrong.example.org", addr, mode, cfg); got.OK || got.Failure != "certificate" {
				t.Fatal("untrusted QUIC endpoint", got)
			}
		})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if got := mobileHTTP3(ctx, "example.com", tlsFixture.Listener.Addr().String(), "direct", &tls.Config{RootCAs: pool}); got.OK || got.Stage != "quic" {
		t.Fatal("HTTP/3 fell back to TCP", got)
	}
}

type capturedPackets struct {
	net.PacketConn
	packets [][]byte
}

func (p *capturedPackets) WriteTo(b []byte, _ net.Addr) (int, error) {
	p.packets = append(p.packets, bytes.Clone(b))
	return len(b), nil
}
func TestMobileDatagramScope(t *testing.T) {
	stun := make([]byte, 20)
	copy(stun, []byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42})
	discovery := make([]byte, 74)
	copy(discovery, []byte{0, 1, 0, 70, 0, 0, 0, 1})
	invalid := bytes.Clone(stun)
	invalid[2] = 8
	response := bytes.Clone(stun)
	response[0] = 1
	for _, tc := range []struct {
		name, mode, owner  string
		packet             []byte
		port, count, calls int
	}{
		{"general", "flow-quic-general", "", quicAlt2, 443, 6, 0},
		{"alt", "flow-quic-alt", "", quicGeneral, 443, 5, 0},
		{"direct", "direct", "", quicGeneral, 443, 0, 0},
		{"telegram", "direct", "telegram", stun, 3478, 2, 1},
		{"discord", "direct", "discord", discovery, 50001, 6, 1},
		{"discord-stun", "direct", "discord", stun, 19294, 6, 1},
		{"unrelated-owner", "direct", "", stun, 50001, 0, 1},
		{"unrelated-port", "direct", "discord", discovery, 55000, 0, 0},
		{"wrong-app", "direct", "telegram", discovery, 50001, 0, 1},
		{"stun-response", "direct", "telegram", response, 3478, 0, 0},
		{"truncated", "direct", "telegram", invalid, 3478, 0, 0},
		{"media", "direct", "discord", []byte{0x80, 0x78, 0, 1}, 50001, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &capturedPackets{}
			target := net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tc.port}
			calls := 0
			pc := MobilePackets(c, target, tc.mode, func() string { calls++; return tc.owner })
			for range 2 {
				if n, err := pc.WriteTo(tc.packet, &target); err != nil || n != len(tc.packet) {
					t.Fatal(n, err)
				}
			}
			if calls != tc.calls || len(c.packets) != tc.count+2 {
				t.Fatal("unexpected prefix or owner queries", len(c.packets), calls)
			}
			for _, raw := range c.packets[tc.count:] {
				if !bytes.Equal(raw, tc.packet) {
					t.Fatal("changed user payload")
				}
			}
		})
	}
}

func TestMobileVoiceMigration(t *testing.T) {
	dir := t.TempDir()
	cfg := Defaults()
	cfg.Local, cfg.Managed, cfg.Auto, cfg.Voice = true, false, false, false
	data, err := json.Marshal(stored{cfg, map[string]map[string]Result{}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "antidpi.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	c := NewMobile(t.Context(), dir)
	defer c.Stop(true)
	if err = c.Start(); err != nil || !c.VoiceEnabled("discord") || !c.VoiceEnabled("telegram") {
		t.Fatal("upgrade", err)
	}
	if err = c.Save(c.State().Revision, cfg); err != nil {
		t.Fatal(err)
	}
	if c.VoiceEnabled("discord") {
		t.Fatal("voice remained enabled")
	}
	c.Stop(true)
	next := NewMobile(t.Context(), dir)
	defer next.Stop(true)
	if next.Snapshot().Config.Voice {
		t.Fatal("overrode explicit opt-out")
	}
}

func TestMobileFlowData(t *testing.T) {
	for hash, raw := range map[string][]byte{
		"2fe18b3bd20807d36704d0b072092ee49ae84edca907a4420ab9a0f0f28fddcf": discordVoice,
		"f4589c57749f956bb30538197a521d7005f8b0a8723b4707e72405e51ddac50a": quicGeneral,
		"0a396c1cc4114927e543a708cb674cffcf8d88147df5f4871fd7d83d4a3fc1cd": quicAlt2,
		"790ebc8b60f2cf0c84ba6ed3c8ab2573353e4771fb44cb43185b7ef9ba372ce8": quicAlt3,
	} {
		if fmt.Sprintf("%x", sha256.Sum256(raw)) != hash {
			t.Fatal("unexpected Flowseal payload")
		}
	}
}

type mobileWrites struct {
	net.Conn
	parts [][]byte
}

func (c *mobileWrites) Write(b []byte) (int, error) {
	c.parts = append(c.parts, bytes.Clone(b))
	return len(b), nil
}

func testClientHello(t *testing.T) []byte {
	t.Helper()
	// Capture one ordinary ClientHello generated locally, without a network.
	a, b := net.Pipe()
	defer b.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	go func() {
		defer a.Close()
		_ = tls.Client(a, &tls.Config{ServerName: "www.example.com"}).HandshakeContext(ctx)
	}()
	buf := make([]byte, 16384)
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func TestMobileTLSSplits(t *testing.T) {
	ctx := t.Context()
	hello := testClientHello(t)
	sld := bytes.Index(hello, []byte("example.com"))
	if sld < 0 {
		t.Fatal("missing host")
	}
	for mode, want := range map[string][]int{
		"mobile-tls-general": {1},
		"mobile-tls-alt2":    {2},
		"mobile-tls-alt4":    {1, sld, sld + 3, sld + 10},
	} {
		c := new(mobileWrites)
		wrapped := MobileSplit(ctx, c, mode)
		if n, err := wrapped.Write(hello); err != nil || n != len(hello) {
			t.Fatal(n, err)
		}
		if !bytes.Equal(bytes.Join(c.parts, nil), hello) {
			t.Fatal("changed TLS contents")
		}
		var at int
		var got []int
		for _, part := range c.parts[:len(c.parts)-1] {
			at += len(part)
			got = append(got, at)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%s: %v, want %v", mode, got, want)
		}
		if _, err := io.WriteString(wrapped, "second write"); err != nil || len(c.parts) != len(want)+2 {
			t.Fatal("split subsequent payload", err)
		}
	}
}

type halfCloseConn struct {
	mobileWrites
	writeClosed bool
}

func (c *halfCloseConn) CloseWrite() error {
	c.writeClosed = true
	return nil
}

func TestSplitAndTelegramCloseWrite(t *testing.T) {
	c1 := &halfCloseConn{}
	s := MobileSplit(t.Context(), c1, "mobile-tls-general")
	wc, ok := s.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("splitConn must implement CloseWrite")
	}
	if err := wc.CloseWrite(); err != nil || !c1.writeClosed {
		t.Fatalf("splitConn CloseWrite failed: %v %v", err, c1.writeClosed)
	}

	c2 := &halfCloseConn{}
	tg := TelegramTCP(t.Context(), c2, nil)
	wc2, ok := tg.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("telegramConn must implement CloseWrite")
	}
	if err := wc2.CloseWrite(); err != nil || !c2.writeClosed {
		t.Fatalf("telegramConn CloseWrite failed: %v %v", err, c2.writeClosed)
	}
}

func TestMobilePacketsSkipsNonMatchingFirstPacket(t *testing.T) {
	c := &capturedPackets{}
	target := net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50001}
	other := net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 50001}
	calls := 0
	pc := MobilePackets(c, target, "direct", func() string { calls++; return "discord" })
	// First packet goes to another peer; second is non-signaling; third is Discord discovery.
	if _, err := pc.WriteTo([]byte{1, 2, 3}, &other); err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo([]byte{0x80, 0x78, 0, 1}, &target); err != nil {
		t.Fatal(err)
	}
	discovery := make([]byte, 74)
	copy(discovery, []byte{0, 1, 0, 70, 0, 0, 0, 1})
	if _, err := pc.WriteTo(discovery, &target); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(c.packets) != 3+6 {
		t.Fatalf("expected discord voice prefix after non-matching packets: calls=%d packets=%d", calls, len(c.packets))
	}
}
