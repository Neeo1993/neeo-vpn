package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"github.com/sagernet/quic-go/http3"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestHostOnly(t *testing.T) {
	for _, code := range []int{200, 302, 404, 405, 426} {
		if !reachable(code) {
			t.Error(code)
		}
	}
	for _, code := range []int{403, 407, 429, 451, 500} {
		if reachable(code) {
			t.Error(code)
		}
	}
}

func TestProbeAddress(t *testing.T) {
	for _, v := range []string{"127.0.0.1", "::1", "10.0.0.1", "::ffff:192.168.1.1", "169.254.169.254", "fe80::1", "100.64.0.1", "fd00::1", "2001:db8::1"} {
		if public(netip.MustParseAddr(v)) {
			t.Error(v)
		}
	}
	if !public(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("blocked public address")
	}
}

func TestLandingPageProbe(t *testing.T) {
	for _, tt := range []struct {
		code, size int
		ok         bool
	}{{200, 2048, true}, {200, 100, false}, {302, 2048, false}, {404, 2048, false}} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.URL.Path != "/" || r.Host != "www.youtube.com" || r.Header.Get("Cookie") != "" {
				t.Error("unexpected request")
			}
			w.WriteHeader(tt.code)
			_, _ = w.Write(make([]byte, tt.size))
		}))
		roots := x509.NewCertPool()
		roots.AddCert(srv.Certificate())
		cfg := &tls.Config{RootCAs: roots, ServerName: "example.com"}
		result := request(t.Context(), "www.youtube.com", srv.Listener.Addr().String(), false, cfg)
		srv.Close()
		if result.OK != tt.ok || result.HTTP != tt.code {
			t.Fatalf("landing %+v: %+v", tt, result)
		}
	}
}

func TestHTTP3Probe(t *testing.T) {
	// Reuse a test-only certificate. No external DNS or Internet connection.
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	server := http3.Server{TLSConfig: &tls.Config{Certificates: fixture.TLS.Certificates}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 3 || r.Method != "HEAD" || r.URL.Path != "/" || r.Host != "example.com" || r.TLS.ServerName != "example.com" {
			t.Errorf("unexpected request %s %s %s", r.Proto, r.Method, r.Host)
		}
		w.WriteHeader(204)
	})}
	go server.Serve(socket)
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	cfg := &tls.Config{RootCAs: roots}
	addr := socket.LocalAddr().String()
	if got := request(ctx, "example.com", addr, true, cfg); !got.OK || got.HTTP != 204 {
		t.Fatalf("HTTP/3: %+v", got)
	}
	if got := request(ctx, "wrong.example.org", addr, true, cfg); got.OK || got.Failure != "certificate" {
		t.Fatalf("certificate: %+v", got)
	}
	// A TLS server on a TCP-only socket cannot satisfy an HTTP/3 probe.
	ctx2, stop := context.WithTimeout(ctx, 150*time.Millisecond)
	defer stop()
	if got := request(ctx2, "example.com", fixture.Listener.Addr().String(), true, cfg); got.OK || got.Stage != "quic" {
		t.Fatalf("unexpected fallback: %+v", got)
	}
}
