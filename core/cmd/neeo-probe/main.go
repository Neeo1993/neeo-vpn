// neeo-probe runs one isolated HTTPS check. It never accepts a URL, a
// credential, a redirect or an arbitrary request body.
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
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

var diagnose func() error

func main() {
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
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
	if e != nil || len(ips) == 0 {
		return
	}
	addr := ips[0]
	for _, ip := range ips {
		if !public(ip) {
			return
		}
		if !addr.Is4() && ip.Is4() {
			addr = ip
		}
	}
	// Pin the validated address while preserving SNI and certificate checks.
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(addr.String(), "443"))
	}}
	req, e := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+h+"/", nil)
	if e != nil {
		return
	}
	start := time.Now()
	res, e := tr.RoundTrip(req)
	if e != nil {
		return
	}
	res.Body.Close()
	if reachable(res.StatusCode) {
		fmt.Print(time.Since(start).Nanoseconds())
	}
}
