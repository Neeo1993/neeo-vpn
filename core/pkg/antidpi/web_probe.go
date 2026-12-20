package antidpi

import (
	"bytes"
	"context"
	"image/jpeg"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
)

var (
	nonPublicProbePrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
	}
	ipv6GlobalUnicastPrefix = netip.MustParsePrefix("2000::/3")
)

func PublicProbeIP(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, prefix := range nonPublicProbePrefixes {
		if prefix.Contains(a) {
			return false
		}
	}
	return a.Is4() || ipv6GlobalUnicastPrefix.Contains(a)
}

// Hosts such as CDNs and WebSocket gateways need not serve a page at /.
// A verified protocol response can establish reachability, not content access.
func ReachableStatus(code int) bool {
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

// Blender Foundation's public Big Buck Bunny. No account or browser data.
const ProbeVideoID = "YE7VzlLtp-4"
const segmentSize = 64 << 10

func ValidThumbnail(body io.Reader) bool {
	data, err := io.ReadAll(io.LimitReader(body, segmentSize+1))
	if err != nil || len(data) > segmentSize {
		return false
	}
	cfg, err := jpeg.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width > 512 || cfg.Height > 512 {
		return false
	}
	_, err = jpeg.Decode(bytes.NewReader(data))
	return err == nil
}

func ResolveProbe(ctx context.Context, h string) (string, string) {
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
	if e != nil || len(ips) == 0 {
		return "", "dns"
	}
	addr := ips[0]
	for _, ip := range ips {
		if !PublicProbeIP(ip) {
			return "", "non_public"
		}
		if !addr.Is4() && ip.Is4() {
			addr = ip
		}
	}
	// Pin the validated address while preserving SNI and certificate checks.
	return net.JoinHostPort(addr.String(), "443"), ""
}

// ProbeResponse applies the same bounded content checks to desktop and
// mobile probes. The caller pins a validated IP and supplies a transport
// that does not follow redirects or share browser state.
func ProbeResponse(ctx context.Context, h string, transport http.RoundTripper, h3 bool, stage *atomic.Int32) Probe {
	// Only built-in origins have fixed paths and predictable content.
	method, path := http.MethodHead, "/"
	switch h {
	case telegramWebHost:
		method = http.MethodGet
		if round, ok := ctx.Value(telegramWebRound{}).(int); ok && round >= 0 && round < 2 {
			path = [2]string{"/a/", "/k/"}[round]
		}
	case "www.youtube.com", "discord.com":
		method = http.MethodGet
	case DiscordCDN:
		method, path = http.MethodGet, "/embed/avatars/0.png"
	case YouTubeImages:
		method, path = http.MethodGet, "/vi/"+ProbeVideoID+"/default.jpg"
	}
	req, e := http.NewRequestWithContext(ctx, method, "https://"+h+path, nil)
	if e != nil {
		return Probe{Failure: "request"}
	}
	res, e := transport.RoundTrip(req)
	if e != nil {
		at := []string{"tcp", "tls", "http", "quic"}[stage.Load()]
		return Probe{Failure: ProbeFailure(at, e), Stage: at}
	}
	defer res.Body.Close()
	if method == http.MethodGet {
		// A successful handshake or response header alone misses stalls
		// during the initial page load. Never store or follow the response.
		if res.StatusCode != http.StatusOK {
			return Probe{Stage: "http", HTTP: res.StatusCode, Failure: "http"}
		}
		if h == telegramWebHost && path != "/" {
			if !telegramHTML(res) {
				return Probe{Stage: "http", HTTP: res.StatusCode, Failure: "content"}
			}
		} else if h == DiscordCDN || h == YouTubeImages {
			if h == DiscordCDN && !validAvatar(res.Body) || h == YouTubeImages && !ValidThumbnail(res.Body) {
				return Probe{Stage: "http", HTTP: res.StatusCode, Failure: "content"}
			}
		} else if _, err := io.CopyN(io.Discard, res.Body, 1024); err != nil {
			return Probe{Stage: "http", HTTP: res.StatusCode, Failure: "http"}
		}
	}
	if h3 && res.ProtoMajor != 3 {
		return Probe{Stage: "quic", Failure: "http"}
	}
	v := Probe{OK: ReachableStatus(res.StatusCode), HTTP: res.StatusCode}
	if !v.OK {
		v.Failure = "http"
	}
	return v
}
