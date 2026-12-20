package antidpi

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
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
	if v == "record" || v == "packet" || v == "combined" {
		return tf.NewConn(conn, ctx, v != "record", v != "packet", 0)
	}
	return conn
}

// Only the first origin of the authorized download is eligible. Keep the
// existing transport for proxies, redirects to other origins and non-HTTPS.
type sourceClient struct {
	base      *http.Transport
	endpoint  Endpoint
	variant   string
	session   *Session
	confirmed func()
}

type closeTransportBody struct {
	io.ReadCloser
	once  sync.Once
	close func()
}

func (b *closeTransportBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.close)
	return err
}

func (s *sourceClient) RoundTrip(req *http.Request) (*http.Response, error) {
	ep, ok := Source("", req.URL.String())
	if !ok || !strings.EqualFold(s.endpoint.Addr, ep.Addr) {
		return s.base.RoundTrip(req)
	}
	var resp *http.Response
	var terminal error
	attempt := func(mode string) error {
		tr := s.base
		cloned := false
		if mode != "direct" {
			tr = s.base.Clone()
			tr.DisableKeepAlives = true
			cloned = true
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, e := s.base.DialContext(ctx, network, addr)
				if e != nil || !strings.EqualFold(addr, ep.Addr) {
					return conn, e
				}
				return wrap(req.Context(), conn, mode), nil
			}
		}
		// Never repeat an HTTP request, including a failed read after a GET.
		var failed, acquired atomic.Bool
		trace := &httptrace.ClientTrace{
			TLSHandshakeDone: func(_ tls.ConnectionState, err error) { failed.Store(err != nil) },
			GotConn:          func(httptrace.GotConnInfo) { acquired.Store(true) },
		}
		var e error
		resp, e = tr.RoundTrip(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
		if cloned {
			if e != nil || resp == nil || resp.Body == nil {
				tr.CloseIdleConnections()
			} else {
				resp.Body = &closeTransportBody{ReadCloser: resp.Body, close: tr.CloseIdleConnections}
			}
		}
		if e != nil && failed.Load() && !acquired.Load() && req.Context().Err() == nil {
			return e
		}
		terminal = e
		return nil
	}
	var err error
	if s.session != nil {
		s.confirmed, err = s.session.Try(req.Context(), attempt)
	} else {
		err = attempt(s.variant)
		if err != nil && (FailureCategory(err) == "reset" || FailureCategory(err) == "timeout") {
			err = attempt("direct")
		}
	}
	if err != nil {
		return nil, err
	}
	return resp, terminal
}

func (c *Controller) Download(id, raw string) (*http.Client, func()) {
	v := c.Assist(false, id)
	if v == "direct" {
		return nil, nil
	}
	ep, ok := Source(id, raw)
	if !ok {
		return nil, nil
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok || base.DialContext == nil {
		return nil, nil
	}
	transport := &sourceClient{base: base, endpoint: ep, variant: v}
	if v == "auto" {
		transport.session = c.Automatic(false, id)
		if transport.session == nil {
			return nil, nil
		}
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: transport}, func() {
		if transport.confirmed != nil {
			transport.confirmed()
		}
	}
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
		if c.cancel != nil || !c.data.Config.Auto || (!c.data.Config.Managed && (c.data.Config.VPN[id] != "" || c.data.Config.Sources[id] != "")) {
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
		for i := range scores {
			// Periodic checks stop after two good ordinary handshakes.
			// A manual comparison always displays the complete matrix.
			if i == 1 && !manual && scores[0].OK == 2 {
				scores = scores[:1]
				break
			}
			for round := 0; round < 2; round++ {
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
