package antidpi

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func simulate(t *testing.T, s *Session, success string, want ...string) func() {
	t.Helper()
	var order []string
	confirm, err := s.Try(t.Context(), func(v string) error {
		order = append(order, v)
		if v == success {
			return nil
		}
		return io.ErrUnexpectedEOF
	})
	if !slices.Equal(order, want) || (success == "") != (err != nil) {
		t.Fatalf("tried %v, want %v, error %v", order, want, err)
	}
	return confirm
}

func TestVPNFallbackOrderAndEvidence(t *testing.T) {
	dir := t.TempDir()
	c := newTest(t, &fakePlatform{}, dir)
	s := c.Automatic(true, "node")
	if c.Assist(true, "node") != "auto" || s == nil {
		t.Fatal("automatic not enabled")
	}
	ok := simulate(t, s, "direct", "direct")
	if s.Status().Confirmed || len(c.Snapshot().Results) > 0 {
		t.Fatal("early connection counted as success")
	}
	ok()
	simulate(t, s, "packet", "direct", "record", "packet")()
	if s.Status().Mode != "packet" || c.Snapshot().Results["verified:node"].Choice != "packet" {
		t.Fatal("missing verified choice")
	}
	simulate(t, s, "packet", "packet")()
	// A fresh tunnel always tries plain TLS first; cached strategy ranks second.
	other := newTest(t, &fakePlatform{}, dir)
	fresh := other.Automatic(true, "node")
	simulate(t, fresh, "packet", "direct", "packet")()
	simulate(t, fresh, "direct", "packet", "direct")()
	if other.Snapshot().Results["verified:node"].Choice != "direct" {
		t.Fatal("did not return to normal")
	}
	simulate(t, other.Automatic(true, "unrelated"), "record", "direct", "record")()
	simulate(t, s, "", "packet", "direct", "record")
	simulate(t, s, "direct", "direct")()
}
func TestFallbackStopsOnUnsafeOrStaleAttempt(t *testing.T) {
	c := newTest(t, &fakePlatform{}, t.TempDir())
	s := c.Automatic(true, "server")
	for _, err := range []error{x509.UnknownAuthorityError{}, errors.New("authentication failure"), context.Canceled, &net.DNSError{Err: "x"}, net.ErrClosed} {
		calls := 0
		_, got := s.Try(t.Context(), func(string) error { calls++; return err })
		if calls != 1 || got != err {
			t.Fatal(calls, got)
		}
	}
	confirm := simulate(t, s, "packet", "direct", "record", "packet")
	cfg := Defaults()
	cfg.Assist = false
	if err := c.Save(1, cfg); err != nil {
		t.Fatal(err)
	}
	confirm()
	if len(c.Snapshot().Results) != 0 || c.Automatic(true, "server") != nil {
		t.Fatal("stale confirmation published")
	}
	simulate(t, s, "", "direct")
	cfg = Defaults()
	cfg.Managed = false
	cfg.VPN["server"] = "packet"
	if err := c.Save(2, cfg); err != nil {
		t.Fatal(err)
	}
	if c.Assist(true, "server") != "packet" || c.Automatic(true, "server") != nil {
		t.Fatal("manual pin overridden")
	}
}

func TestSubscriptionNeverReplaysRequest(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		conn, _, e := w.(http.Hijacker).Hijack()
		if e == nil {
			conn.Close()
		}
	}))
	defer server.Close()
	base := server.Client().Transport.(*http.Transport).Clone()
	base.Proxy = nil
	base.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	base.TLSClientConfig.ServerName = "example.com"
	c := newTest(t, &fakePlatform{}, t.TempDir())
	s := &sourceClient{base: base, endpoint: Endpoint{Addr: "example.com:443"}, session: c.Automatic(false, "source")}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", nil)
	// Prevent the environment proxy from making this test leave loopback.
	if p, _ := http.ProxyFromEnvironment(req); p != nil {
		t.Skip("system proxy is configured")
	}
	_, err := s.RoundTrip(req)
	if err == nil || requests.Load() != 1 || s.session.Status().Attempts != [3]int{1, 0, 0} {
		t.Fatalf("err=%v requests=%d attempts=%v", err, requests.Load(), s.session.Status())
	}
}
func TestSubscriptionRetriesOnlyBeforeGET(t *testing.T) {
	var requests, connections atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(200) }))
	defer server.Close()
	base := server.Client().Transport.(*http.Transport).Clone()
	base.Proxy = nil
	base.TLSClientConfig.ServerName = "example.com"
	base.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		if connections.Add(1) == 1 {
			a, b := net.Pipe()
			go func() { defer b.Close(); _, _ = b.Read(make([]byte, 65536)) }()
			return a, nil
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	c := newTest(t, &fakePlatform{}, t.TempDir())
	s := &sourceClient{base: base, endpoint: Endpoint{Addr: "example.com:443"}, session: c.Automatic(false, "source")}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/", nil)
	if p, _ := http.ProxyFromEnvironment(req); p != nil {
		t.Skip("system proxy is configured")
	}
	resp, err := s.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if requests.Load() != 1 || connections.Load() != 2 || s.session.Status().Confirmed {
		t.Fatal(requests.Load(), connections.Load(), s.session.Status())
	}
	s.confirmed()
	if s.session.Status().Mode != "record" {
		t.Fatal(s.session.Status())
	}
}

func TestLocalReportIsAnonymous(t *testing.T) {
	c := newTest(t, &fakePlatform{}, t.TempDir())
	cfg := Defaults()
	cfg.Managed, cfg.Auto = false, false
	cfg.Local = true
	if err := c.Save(1, cfg); err != nil {
		t.Fatal(err)
	}
	if e := c.Start(); e != nil {
		t.Fatal(e)
	}
	r := c.Report()
	c.CheckLocal(t.Context(), &r)
	data, _ := json.Marshal(r)
	if len(r.Checks) != 15 || !r.Checks[12].Thumbnail || !r.Checks[13].Video || !r.Checks[14].Avatar || !r.Checks[14].Selected || len(c.Snapshot().Results) != 0 ||
		strings.Contains(string(data), "youtube") || strings.Contains(string(data), "mock") ||
		strings.Contains(string(data), "discord") || strings.Contains(string(data), "/embed/") {
		t.Fatal(string(data))
	}
}
func TestNetworkChangeInvalidatesEvidence(t *testing.T) {
	c := newTest(t, &fakePlatform{}, t.TempDir())
	s := c.Automatic(true, "server")
	late := simulate(t, s, "record", "direct", "record")
	c.mu.Lock()
	c.net = "new"
	c.state.Generation++
	c.mu.Unlock()
	late()
	if s.Status().Confirmed || len(c.Snapshot().Results) > 0 {
		t.Fatal("wrong network")
	}
	simulate(t, s, "direct", "direct")
}

func TestWinsockCodes(t *testing.T) {
	for code, expected := range map[int]string{10053: "reset", 10054: "reset", 10060: "timeout", 10061: "other"} {
		e := &net.OpError{Op: "read", Net: "tcp", Err: syscall.Errno(code)}
		if FailureCategory(e) != expected {
			t.Error(code)
		}
	}
}

func TestCancelledAttempt(t *testing.T) {
	s := newTest(t, &fakePlatform{}, t.TempDir()).Automatic(true, "server")
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	calls := 0
	_, err := s.Try(ctx, func(string) error { calls++; cancel(); return io.EOF })
	if calls != 1 || !errors.Is(err, context.Canceled) {
		t.Fatal(calls, err)
	}
}

func TestPinActiveVPNSessionPreservesStrategy(t *testing.T) {
	c := newTest(t, &fakePlatform{}, t.TempDir())
	s := c.Automatic(true, "server")
	simulate(t, s, "record", "direct", "record")()
	cfg := Defaults()
	cfg.Managed = false
	cfg.VPN["server"] = "record"
	if err := c.Save(1, cfg); err != nil {
		t.Fatal(err)
	}
	// Pinning the working strategy on an active session must keep using it, not revert to direct.
	simulate(t, s, "record", "record")
	if s.Status().Mode != "record" {
		t.Fatalf("mode = %q, want record", s.Status().Mode)
	}
}

func TestCopyNetworkEvictsOldest(t *testing.T) {
	c := newTest(t, &fakePlatform{}, t.TempDir())
	c.mu.Lock()
	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 8; i++ {
		key := string(rune('a' + i))
		c.data.Networks[key] = map[string]Result{
			"youtube": {Choice: "direct", At: base.Add(time.Duration(i) * time.Minute)},
		}
	}
	networks, _ := c.copyNetwork("new-net")
	c.mu.Unlock()
	if len(networks) != 8 {
		t.Fatalf("len = %d, want 8", len(networks))
	}
	if _, exists := networks["a"]; exists {
		t.Fatal("oldest network 'a' was not evicted")
	}
	if _, exists := networks["h"]; !exists {
		t.Fatal("newest network 'h' was unexpectedly evicted")
	}
}
