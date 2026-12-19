package antidpi

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	tf "github.com/sagernet/sing-box/common/tlsfragment"
)

// Endpoint is internal. It contains neither a subscription path nor user credentials.
type Endpoint struct{ ID, Addr, SNI string }

func Source(id, raw string) (Endpoint, bool) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" {
		return Endpoint{}, false
	}
	h, e := Domain(u.Hostname())
	if e != nil {
		return Endpoint{}, false
	}
	if proxy, err := http.ProxyFromEnvironment(&http.Request{URL: u}); err != nil || proxy != nil {
		return Endpoint{}, false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return Endpoint{"tls:" + id, net.JoinHostPort(h, port), h}, true
}

func wrap(ctx context.Context, conn net.Conn, v string) net.Conn {
	if v == "record" || v == "packet" {
		return tf.NewConn(conn, ctx, v == "packet", v == "record", 0)
	}
	return conn
}

// Only the first origin of the authorized download is eligible. Keep the
// existing transport for proxies, redirects to other origins and non-HTTPS.
type sourceClient struct {
	base     *http.Transport
	endpoint Endpoint
	variant  string
}

func (s sourceClient) RoundTrip(req *http.Request) (*http.Response, error) {
	ep, ok := Source("", req.URL.String())
	if !ok || s.endpoint.Addr != ep.Addr {
		return s.base.RoundTrip(req)
	}
	tr := s.base.Clone()
	tr.DisableKeepAlives = true
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, e := s.base.DialContext(ctx, network, addr)
		if e != nil || addr != ep.Addr {
			return conn, e
		}
		return wrap(req.Context(), conn, s.variant), nil
	}
	// Retry only a failed handshake. The subscription request has not
	// been transmitted at that point. Never replay a completed HTTP request.
	var failed atomic.Bool
	trace := &httptrace.ClientTrace{TLSHandshakeDone: func(_ tls.ConnectionState, err error) { failed.Store(err != nil) }}
	resp, err := tr.RoundTrip(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	if err != nil && failed.Load() && req.Context().Err() == nil {
		return s.base.RoundTrip(req)
	}
	return resp, err
}
func (c *Controller) Download(id, raw string) *http.Client {
	v := c.Assist(false, id)
	if v == "direct" {
		return nil
	}
	ep, ok := Source(id, raw)
	if !ok {
		return nil
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok || base.DialContext == nil {
		return nil
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: sourceClient{base, ep, v}}
}

func (e Endpoint) measure(ctx context.Context, v string) (time.Duration, bool) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	start := time.Now()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", e.Addr)
	if err != nil {
		return 0, false
	}
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	_ = raw.SetDeadline(deadline)
	conn := tls.Client(wrap(ctx, raw, v), &tls.Config{ServerName: e.SNI, MinVersion: tls.VersionTLS12})
	err = conn.HandshakeContext(ctx)
	return time.Since(start), err == nil
}

func (c *Controller) TestTLS(ep Endpoint, manual bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || !c.data.Config.Assist || !strings.HasPrefix(ep.ID, "tls:") {
		return errInvalid
	}
	if !manual {
		id := strings.TrimPrefix(ep.ID, "tls:")
		if c.cancel != nil || !c.data.Config.Auto || c.data.Config.VPN[id] != "" || c.data.Config.Sources[id] != "" {
			return nil
		}
	}
	c.cancelTest()
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.epoch++
	c.state.Version++
	c.state.Testing = ep.ID
	c.state.Done = 0
	c.state.Total = 6
	go func(epoch uint64) {
		scores := []Score{{Strategy: "direct"}, {Strategy: "record"}, {Strategy: "packet"}}
		for round := 0; round < 2; round++ {
			for i := range scores {
				if ctx.Err() != nil {
					return
				}
				s := &scores[i]
				d, ok := ep.measure(ctx, s.Strategy)
				s.Total++
				if ok {
					s.OK++
					s.MS += d.Milliseconds()
				}
				c.mu.Lock()
				if epoch != c.epoch {
					c.mu.Unlock()
					return
				}
				c.state.Done++
				c.state.Version++
				c.mu.Unlock()
			}
		}
		for i := range scores {
			if scores[i].OK > 0 {
				scores[i].MS /= int64(scores[i].OK)
			}
		}
		c.finish(epoch, map[string]Result{ep.ID: {Scores: scores, At: time.Now()}})
	}(c.epoch)
	return nil
}
