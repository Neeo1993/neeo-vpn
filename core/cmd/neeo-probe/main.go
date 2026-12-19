// neeo-probe runs one isolated HTTPS check. It never accepts a URL, a
// credential, a redirect or an arbitrary request body.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
	quic "github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
)

func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, prefix := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "2001:db8::/32", "2002::/16"} {
		if netip.MustParsePrefix(prefix).Contains(a) {
			return false
		}
	}
	return a.Is4() || netip.MustParsePrefix("2000::/3").Contains(a)
}

// Hosts such as CDNs and WebSocket gateways need not serve a page at /.
// A verified protocol response can establish reachability, not content access.
func reachable(code int) bool {
	return (code >= 200 && code < 400) || code == http.StatusNotFound || code == http.StatusMethodNotAllowed || code == http.StatusUpgradeRequired
}

// Only decode a small, bounded public image. A CDN error page can also
// return HTTP 200. Neither the response nor a user-supplied URL is stored.
func validAvatar(body io.Reader) bool {
	const limit = 64 << 10
	b, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil || len(b) > limit {
		return false
	}
	size, err := png.DecodeConfig(bytes.NewReader(b))
	if err != nil || size.Width > 512 || size.Height > 512 {
		return false
	}
	_, err = png.Decode(bytes.NewReader(b))
	return err == nil
}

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
	address, failure := resolve(ctx, h)
	if failure != "" {
		return antidpi.Probe{Failure: failure}
	}
	return request(ctx, h, address, h3, nil)
}

func resolve(ctx context.Context, h string) (string, string) {
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
	if e != nil || len(ips) == 0 {
		return "", "dns"
	}
	addr := ips[0]
	for _, ip := range ips {
		if !public(ip) {
			return "", "non_public"
		}
		if !addr.Is4() && ip.Is4() {
			addr = ip
		}
	}
	// Pin the validated address while preserving SNI and certificate checks.
	return net.JoinHostPort(addr.String(), "443"), ""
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
	// Only built-in origins have fixed paths and predictable content.
	method, path := http.MethodHead, "/"
	switch h {
	case "www.youtube.com", "discord.com", "web.telegram.org":
		method = http.MethodGet
	case antidpi.DiscordCDN:
		method, path = http.MethodGet, "/embed/avatars/0.png"
	case antidpi.YouTubeImages:
		method, path = http.MethodGet, "/vi/"+sampleVideo+"/default.jpg"
	}
	req, e := http.NewRequestWithContext(ctx, method, "https://"+h+path, nil)
	if e != nil {
		return antidpi.Probe{Failure: "request"}
	}
	res, e := transport.RoundTrip(req)
	if e != nil {
		at := []string{"tcp", "tls", "http", "quic"}[stage.Load()]
		return antidpi.Probe{Failure: antidpi.ProbeFailure(at, e), Stage: at}
	}
	defer res.Body.Close()
	if method == http.MethodGet {
		// A successful handshake or response header alone misses stalls
		// during the initial page load. Never store or follow the response.
		if res.StatusCode != http.StatusOK {
			return antidpi.Probe{Stage: "http", HTTP: res.StatusCode, Failure: "http"}
		}
		if h == antidpi.DiscordCDN || h == antidpi.YouTubeImages {
			if h == antidpi.DiscordCDN && !validAvatar(res.Body) || h == antidpi.YouTubeImages && !validThumbnail(res.Body) {
				return antidpi.Probe{Stage: "http", HTTP: res.StatusCode, Failure: "content"}
			}
		} else if _, err := io.CopyN(io.Discard, res.Body, 1024); err != nil {
			return antidpi.Probe{Stage: "http", HTTP: res.StatusCode, Failure: "http"}
		}
	}
	if h3 && res.ProtoMajor != 3 {
		return antidpi.Probe{Stage: "quic", Failure: "http"}
	}
	v := antidpi.Probe{OK: reachable(res.StatusCode), HTTP: res.StatusCode}
	if !v.OK {
		v.Failure = "http"
	}
	return v
}
