//go:build with_core_runtime

package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	"github.com/sagernet/sing-box/adapter"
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
	plan := compiler.AndroidLocalPlan()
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
	if err = backend.StartSingBox(context.WithValue(ctx, localKey{}, choose), raw); err != nil {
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
