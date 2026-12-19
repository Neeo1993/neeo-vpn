//go:build with_core_runtime

package engine

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
)

type testDialPolicy struct {
	attempts  int
	confirmed atomic.Bool
}

func (p *testDialPolicy) Try(_ context.Context, open func(string) error) (func(), error) {
	var err error
	for _, mode := range []string{"direct", "record", "packet"} {
		p.attempts++
		err = open(mode)
		if err == nil {
			return func() { p.confirmed.Store(true) }, nil
		}
		if antidpi.FailureCategory(err) != "reset" {
			return nil, err
		}
	}
	return nil, err
}

// All sockets stay on loopback. Force the first TLS connection to close and
// require fresh TLS on the second connection to the same test listener.
func TestAssistedSingBoxDial(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "ordinary"
		if fail {
			name = "fallback"
		}
		t.Run(name, func(t *testing.T) {
			endpoint := httptest.NewTLSServer(nil)
			cert := endpoint.TLS.Certificates[0]
			endpoint.Close()
			ln, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer ln.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			go func() {
				if fail {
					first, e := ln.Accept()
					if e != nil {
						return
					}
					_ = first.SetDeadline(time.Now().Add(4 * time.Second))
					_, _ = io.CopyN(io.Discard, first, 1)
					first.Close()
				}
				raw, e := ln.Accept()
				if e != nil {
					return
				}
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
				tlsConn := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}})
				b := make([]byte, 1024)
				if _, e = tlsConn.Read(b); e == nil {
					_, _ = tlsConn.Write([]byte("ok"))
				}
			}()
			cfg := map[string]any{"log": map[string]any{"disabled": true}, "outbounds": []any{map[string]any{
				"type": "trojan", "tag": "proxy", "server": "127.0.0.1", "server_port": ln.Addr().(*net.TCPAddr).Port,
				"password": randomBridgeToken(12), "tls": map[string]any{"enabled": true, "server_name": "example.com", "insecure": true},
			}}}
			b, _ := json.Marshal(cfg)
			p := new(testDialPolicy)
			backend := &coreRuntimeBackend{}
			if e := backend.StartSingBox(context.WithValue(ctx, assistKey{}, assistBinding{p}), b); e != nil {
				t.Fatal(e)
			}
			defer backend.StopSingBox()
			conn, e := backend.DialProxy(ctx, "tcp", "test.invalid:443")
			if e != nil {
				t.Fatal(e)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
			want := 1
			if fail {
				want = 2
			}
			if p.confirmed.Load() || p.attempts != want {
				t.Fatalf("before exchange: confirmed=%v attempts=%d", p.confirmed.Load(), p.attempts)
			}
			if _, e := conn.Write([]byte("test")); e != nil {
				t.Fatal(e)
			}
			got := make([]byte, 2)
			if _, e := io.ReadFull(conn, got); e != nil || string(got) != "ok" || !p.confirmed.Load() {
				t.Fatal("missing response", e)
			}
		})
	}
}
