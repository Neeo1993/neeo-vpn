// neeo-probe runs one isolated HTTPS check. It never accepts a URL, a
// credential, a redirect or an arbitrary request body.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"sync/atomic"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
	quic "github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
)

var diagnose func() error
var player func() string

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--youtube-player" && player != nil {
		fmt.Println(player())
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--youtube-media" {
		runVideo()
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--diagnose" && diagnose != nil {
		if err := diagnose(); err != nil {
			fmt.Fprintln(os.Stderr, "Could not create the local report.")
			os.Exit(1)
		}
		return
	}
	b, e := io.ReadAll(io.LimitReader(os.Stdin, 254))
	if e != nil {
		return
	}
	h, e := antidpi.Domain(string(b))
	if e != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	result := check(ctx, h, len(os.Args) == 2 && os.Args[1] == "--http3")
	result.MS = max(1, time.Since(start).Milliseconds())
	_ = json.NewEncoder(os.Stdout).Encode(result)
}

func check(ctx context.Context, h string, h3 bool) antidpi.Probe {
	address, failure := antidpi.ResolveProbe(ctx, h)
	if failure != "" {
		return antidpi.Probe{Failure: failure}
	}
	return request(ctx, h, address, h3, nil)
}

// Only the test fixture supplies a custom TLS root. HTTP/3 never falls back
// to TCP, a redirect or the system proxy.
func request(ctx context.Context, h, address string, h3 bool, tlsConfig *tls.Config) antidpi.Probe {
	var stage atomic.Int32
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() { stage.Store(1) },
		GotConn:           func(httptrace.GotConnInfo) { stage.Store(2) },
	}
	ctx = httptrace.WithClientTrace(ctx, trace)
	tr := &http.Transport{TLSClientConfig: tlsConfig, DisableKeepAlives: true, ForceAttemptHTTP2: true, MaxResponseHeaderBytes: 32768, DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}}
	var transport http.RoundTripper = tr
	if h3 {
		stage.Store(3)
		q := &http3.Transport{TLSClientConfig: tlsConfig, MaxResponseHeaderBytes: 32768,
			Dial: func(_ context.Context, _ string, conf *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
				conn, err := quic.DialAddr(ctx, address, conf, cfg)
				if err == nil {
					stage.Store(2)
				}
				return conn, err
			}}
		defer q.Close()
		transport = q
	}
	return antidpi.ProbeResponse(ctx, h, transport, h3, &stage)
}
