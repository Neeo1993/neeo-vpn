//go:build with_core_runtime

package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	quic "github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Send the routed connection to the ephemeral loopback fixture after
// sniffing. No device, TUN privileges, public DNS or public site required.
type localFixture struct {
	adapter.ConnectionManager
	port uint16
	seen chan adapter.InboundContext
}

func (f localFixture) NewConnection(ctx context.Context, d N.Dialer, conn net.Conn, m adapter.InboundContext, close N.CloseHandlerFunc) {
	f.seen <- m
	m.Destination.Port = f.port
	f.ConnectionManager.NewConnection(ctx, d, conn, m, close)
}

func TestAndroidLocalRouting(t *testing.T) {
	plan := compiler.AndroidLocalPlan(false)
	if err := ValidateOptions(plan); err != nil {
		t.Fatal(err)
	}
	delete(plan, "inbounds")
	delete(plan["route"].(map[string]any), "auto_detect_interface")
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	backend := &coreRuntimeBackend{}
	choose := func(host string) string {
		if host == "example.com" {
			return "combined"
		}
		return "direct"
	}
	if err = backend.StartSingBox(context.WithValue(ctx, localKey{}, localPolicy{tls: choose, quic: choose, voice: func(string) bool { return false }}), raw); err != nil {
		t.Fatal(err)
	}
	defer backend.StopSingBox()
	ob, _ := backend.sbBox.Outbound().Outbound("direct")
	local, ok := ob.(*localOutbound)
	if !ok {
		t.Fatalf("missing local handler: %T", ob)
	}
	seen := make(chan adapter.InboundContext, 1)
	local.manager = localFixture{local.manager, uint16(srv.Listener.Addr().(*net.TCPAddr).Port), seen}
	for _, port := range []uint16{443, 8443} {
		client, server := net.Pipe()
		metadata := adapter.InboundContext{Destination: M.ParseSocksaddrHostPort("127.0.0.1", port), Network: "tcp"}
		go backend.sbBox.Router().RouteConnectionEx(ctx, server, metadata, nil)
		tlsConn := tls.Client(client, &tls.Config{ServerName: "example.com", RootCAs: pool})
		err = tlsConn.HandshakeContext(ctx)
		client.Close()
		if err != nil {
			t.Fatal(err)
		}
		m := <-seen
		if m.TLSFragment != (port == 443) || m.TLSRecordFragment != (port == 443) || m.Destination != metadata.Destination {
			t.Fatalf("unexpected handling of port %d, protocol=%s domain=%s", port, m.Protocol, m.Domain)
		}
	}
	// Pass already sniffed metadata to the local outbound. The real TLS
	// connection still verifies the loopback fixture's own certificate.
	videoController := antidpi.NewMobile(ctx, t.TempDir())
	defer videoController.Stop(true)
	local.policy.video = videoController.BeginVideoSession("tcp")
	client, server := net.Pipe()
	metadata := adapter.InboundContext{Destination: M.ParseSocksaddrHostPort("127.0.0.1", 443), Network: "tcp", Protocol: "tls", Domain: "media.googlevideo.com"}
	go local.NewConnection(ctx, server, metadata, nil)
	tlsConn := tls.Client(client, &tls.Config{ServerName: "example.com", RootCAs: pool})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		client.Close()
		t.Fatal(err)
	}
	client.Close()
	<-seen
	// The copy loop may still be returning from its final write.
	for {
		stats := videoController.LogReport("test", 0).Video
		if stats != nil && stats.TCP.Started == 1 && stats.Connected == 1 && stats.TCP.Replies == 1 {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("missing video TCP counters: %+v", stats)
		}
		time.Sleep(time.Millisecond)
	}
	other := &coreRuntimeBackend{}
	if err = other.StartSingBox(ctx, raw); err != nil {
		t.Fatal(err)
	}
	defer other.StopSingBox()
	normal, _ := other.sbBox.Outbound().Outbound("direct")
	if _, ok := normal.(*localOutbound); ok {
		t.Fatal("handler escaped into an ordinary instance")
	}
}

// Stop before dialing. Only the test client and the sniffing socket use UDP,
// both bound to loopback. The public destination exists in metadata alone.
type packetRouteFixture struct {
	adapter.ConnectionManager
	mode     string
	metadata adapter.InboundContext
	owner    func() string
}

func (p *packetRouteFixture) NewPacketConnection(_ context.Context, d N.Dialer, conn N.PacketConn, m adapter.InboundContext, _ N.CloseHandlerFunc) {
	if conn != nil {
		defer conn.Close()
	}
	p.metadata = m
	if l, ok := d.(localDialer); ok {
		p.mode, p.owner = l.mode, l.owner
	}
}

func TestAndroidLocalQUICRouting(t *testing.T) {
	for _, tc := range []struct {
		host             string
		videoTCP, reject bool
	}{
		{"example.com", false, false},
		{"media.googlevideo.com", false, false},
		{"media.googlevideo.com", true, true},
		{"othergooglevideo.com", true, false},
	} {
		t.Run(tc.host, func(t *testing.T) {
			checkLocalQUIC(t, tc.host, tc.videoTCP, tc.reject)
		})
	}
}

func checkLocalQUIC(t *testing.T, domain string, videoTCP, reject bool) {
	plan := compiler.AndroidLocalPlan(videoTCP)
	delete(plan, "inbounds")
	delete(plan["route"].(map[string]any), "auto_detect_interface")
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	controller := antidpi.NewMobile(ctx, t.TempDir())
	defer controller.Stop(true)
	mode := "free"
	if videoTCP {
		mode = "tcp"
	}
	policy := localPolicy{video: controller.BeginVideoSession(mode), quic: func(host string) string {
		if host == domain {
			return "flow-quic-alt"
		}
		return "direct"
	}}
	backend := &coreRuntimeBackend{}
	if err = backend.StartSingBox(context.WithValue(ctx, localKey{}, policy), raw); err != nil {
		t.Fatal(err)
	}
	defer backend.StopSingBox()
	ob, _ := backend.sbBox.Outbound().Outbound("direct")
	local := ob.(*localOutbound)
	fixture := new(packetRouteFixture)
	local.manager = fixture
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, _ := quic.DialAddr(ctx, pc.LocalAddr().String(), &tls.Config{ServerName: domain, NextProtos: []string{"h3"}}, nil)
		if c != nil {
			c.CloseWithError(0, "")
		}
	}()
	metadata := adapter.InboundContext{Source: M.ParseSocksaddrHostPort("172.19.0.1", 60001), Destination: M.ParseSocksaddrHostPort("1.1.1.1", 443), Network: "udp"}
	backend.sbBox.Router().RoutePacketConnectionEx(ctx, bufio.NewPacketConn(pc), metadata, nil)
	cancel()
	<-done
	stats := controller.LogReport("test", 0).Video
	if stats == nil || stats.TCPOnly != videoTCP || (stats.QUIC.Started == 1) != (domain == "media.googlevideo.com" && !reject) {
		t.Fatalf("video counters: %+v", stats)
	}
	if reject {
		if fixture.metadata.Network != "" || ctx.Err() == context.DeadlineExceeded {
			t.Fatal("video QUIC was forwarded or timed out")
		}
		return
	}
	if fixture.metadata.Domain != domain || fixture.mode != "flow-quic-alt" {
		t.Fatalf("QUIC sniff: %s %s %s %v", fixture.metadata.Protocol, fixture.metadata.Domain, fixture.mode, fixture.metadata.SniffError)
	}
}

type voiceFinder string

func (f voiceFinder) VoiceOwner(req *adapter.FindConnectionOwnerRequest) string {
	if req.IpProtocol != 17 || req.SourcePort != 60001 || req.DestinationPort != 50000 {
		return ""
	}
	return string(f)
}

type telegramFinder string

func (f telegramFinder) VoiceOwner(req *adapter.FindConnectionOwnerRequest) string {
	if req.IpProtocol != 6 || req.SourcePort != 60001 {
		return ""
	}
	return string(f)
}
func TestAndroidLocalTelegram(t *testing.T) {
	for _, tc := range []struct {
		app, ip  string
		port     uint16
		expected bool
	}{
		{"org.telegram.messenger", "149.154.167.28", 443, true},
		{"org.telegram.messenger.web", "149.154.167.28", 5222, true},
		{"org.telegram.messenger.beta", "149.154.167.28", 80, true},
		{"com.android.chrome", "149.154.167.28", 443, false},
		{"", "149.154.167.28", 443, false},
		{"org.telegram.messenger", "149.154.167.28", 25, false},
		{"org.telegram.messenger", "1.1.1.1", 443, false},
	} {
		l := &localOutbound{finder: telegramFinder(tc.app), policy: localPolicy{telegram: func(ip netip.Addr) antidpi.TelegramObserver {
			if ip.String() != "149.154.167.28" {
				return nil
			}
			return func(antidpi.TelegramObservation, error) {}
		}}}
		m := adapter.InboundContext{Source: M.ParseSocksaddrHostPort("172.19.0.1", 60001), Destination: M.ParseSocksaddrHostPort(tc.ip, tc.port)}
		if (l.telegramFlow(m) != nil) != tc.expected {
			t.Fatal(tc)
		}
	}
}
func TestAndroidLocalVoiceScope(t *testing.T) {
	for _, tc := range []struct {
		app, ip, expected string
		enabled           bool
	}{
		{"com.discord", "1.1.1.1", "discord", true},
		{"org.telegram.messenger", "1.1.1.1", "telegram", true},
		{"com.android.chrome", "1.1.1.1", "", true},
		{"com.discord", "192.168.1.1", "", true},
		{"com.discord", "1.1.1.1", "", false},
		{"", "1.1.1.1", "", true},
	} {
		fixture := new(packetRouteFixture)
		l := &localOutbound{manager: fixture, finder: voiceFinder(tc.app), policy: localPolicy{voice: func(string) bool { return tc.enabled }}}
		m := adapter.InboundContext{Source: M.ParseSocksaddrHostPort("172.19.0.1", 60001), Destination: M.ParseSocksaddrHostPort(tc.ip, 50000)}
		l.NewPacketConnection(t.Context(), nil, m, nil)
		got := ""
		if fixture.owner != nil {
			got = fixture.owner()
		}
		if got != tc.expected {
			t.Errorf("%+v => %q", tc, got)
		}
	}
}

type countingOwner int

func (n *countingOwner) VoiceOwner(*adapter.FindConnectionOwnerRequest) string {
	(*n)++
	return "org.telegram.messenger"
}

func TestAndroidLocalTelegramObservation(t *testing.T) {
	const known = "149.154.167.28"
	var calls countingOwner
	var events []antidpi.TelegramObservation
	l := &localOutbound{finder: &calls, policy: localPolicy{telegram: func(ip netip.Addr) antidpi.TelegramObserver {
		if ip.String() != known {
			return nil
		}
		return func(obs antidpi.TelegramObservation, _ error) { events = append(events, obs) }
	}}}
	for _, tc := range []struct {
		ip, proto string
		port      uint16
	}{
		{known, "", 6000}, {"1.1.1.1", "", 443}, {known, "tls", 443},
		{known, "http", 80}, {"192.168.0.1", "", 443},
	} {
		m := adapter.InboundContext{Source: M.ParseSocksaddrHostPort("172.19.0.1", 60001), Destination: M.ParseSocksaddrHostPort(tc.ip, tc.port), Protocol: tc.proto}
		if l.telegramFlow(m) != nil || calls != 0 || len(events) != 0 {
			t.Fatal(tc, calls, events)
		}
	}
	m := adapter.InboundContext{Source: M.ParseSocksaddrHostPort("172.19.0.1", 60001), Destination: M.ParseSocksaddrHostPort(known, 443)}
	if l.telegramFlow(m) == nil || calls != 1 || len(events) != 1 || events[0] != antidpi.TelegramMatched {
		t.Fatal(calls, events)
	}
}
