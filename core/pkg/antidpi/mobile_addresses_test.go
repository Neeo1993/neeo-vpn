package antidpi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// All addresses in these tests are metadata for injected dialers.
// No DNS lookup or connection leaves the test process.
func TestMobileAddressFallback(t *testing.T) {
	ips := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("::ffff:1.1.1.1"),
		netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("9.9.9.9"),
		netip.MustParseAddr("2606:4700:4700::1111"), netip.MustParseAddr("2606:4700:4700::1001"),
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var calls atomic.Int32
	p := probeAddresses(ctx, time.Now(), ips, func(attempt context.Context, addr string) Probe {
		calls.Add(1)
		if _, ok := attempt.Deadline(); !ok {
			t.Error("unbounded attempt")
		}
		switch addr {
		case "1.1.1.1:443":
			return Probe{Stage: "tcp", Failure: "timeout"}
		case "8.8.8.8:443":
			return Probe{OK: true, HTTP: 200}
		case "[2606:4700:4700::1111]:443", "[2606:4700:4700::1001]:443":
			return Probe{Stage: "tcp", Failure: "unreachable"}
		default:
			t.Errorf("unexpected dial %s", addr)
			return Probe{}
		}
	})
	if !p.OK || calls.Load() != 4 || p.paths.IPv4.OK != 1 || p.paths.IPv4.Attempts != 2 || p.paths.IPv6.Attempts != 2 || p.paths.IPv6.Failure != "unreachable" {
		t.Fatal(p, calls.Load())
	}
	var h HostScore
	h.recordIP(p)
	h.recordIP(p)
	if h.IP.IPv4.Attempts != 4 || h.IP.IPv6.Attempts != 4 || h.BeforeTLS != 0 {
		t.Fatal(h)
	}
	bad := append(ips, netip.MustParseAddr("10.0.0.1"))
	if p := probeAddresses(ctx, time.Now(), bad, func(context.Context, string) Probe { calls.Add(1); return Probe{OK: true} }); p.Failure != "non_public" || calls.Load() != 4 {
		t.Fatal("did not validate all answers")
	}
}

func TestMobileIPv6RescueAndTLSFailure(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")}
	for _, ipv6 := range []Probe{{OK: true, HTTP: 200}, {Failure: "certificate", Stage: "tls"}, {Failure: "http", Stage: "http"}} {
		p := probeAddresses(t.Context(), time.Now(), ips, func(_ context.Context, addr string) Probe {
			if strings.HasPrefix(addr, "[") {
				return ipv6
			}
			return Probe{Failure: "timeout", Stage: "tcp"}
		})
		if p.OK != ipv6.OK || p.Stage != ipv6.Stage || p.Failure != ipv6.Failure || p.paths.IPv4.Attempts != 1 || p.paths.IPv6.Attempts != 1 {
			t.Fatal(p)
		}
		var h HostScore
		h.recordIP(p)
		if h.BeforeTLS != 0 {
			t.Fatal("advanced past dial")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if p := probeAddresses(ctx, time.Now(), ips, func(context.Context, string) Probe { t.Error("cancelled dial"); return Probe{} }); p.Failure != "cancelled" {
		t.Fatal(p)
	}
}

func TestMobileTelegramReasonsAndEpoch(t *testing.T) {
	p := &mobilePlatform{wake: make(chan struct{}, 1)}
	c := open(t.Context(), t.TempDir(), p)
	defer c.Stop(true)
	c.MobileNetwork("one")
	cfg := Defaults()
	cfg.Local, cfg.Managed, cfg.Auto = true, false, false
	if err := c.Save(c.State().Revision, cfg); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	v4 := c.TelegramObserver(netip.MustParseAddr("::ffff:149.154.167.28"))
	v6 := c.TelegramObserver(netip.MustParseAddr("2001:b28:f23d::1234"))
	for _, reason := range []error{context.DeadlineExceeded, syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.ENETUNREACH, context.Canceled, syscall.EACCES, errors.New("secret-error")} {
		v4(TelegramFailed, &net.OpError{Op: "dial", Net: "tcp", Err: reason})
	}
	v6(TelegramConnected, nil)
	v6(TelegramReceived, nil)
	v6(TelegramUnknownOwner, nil)
	report := c.LogReport("1", 0)
	n := report.Telegram
	if !n.Enabled || n.Failed != 7 || n.Established != 1 || n.Responses != 1 || n.UnclassifiedTCP != 8 || n.IPv4 != (TelegramFamily{Failed: 7, Timeout: 1, Reset: 1, Refused: 1, Unreachable: 1, Cancelled: 1, Denied: 1, Other: 1}) || n.IPv6 != (TelegramFamily{Established: 1, Responses: 1, UnknownOwner: 1}) {
		t.Fatal(n)
	}
	b, _ := json.Marshal(report)
	for _, secret := range []string{"secret-error", "149.154.", "f23d", "2001:b28"} {
		if strings.Contains(string(b), secret) {
			t.Fatal("private fields")
		}
	}
	c.MobileNetwork("two")
	v4(TelegramFailed, syscall.ETIMEDOUT)
	v6(TelegramReceived, nil)
	if s := c.Snapshot().Telegram; s.UnclassifiedTCP != 0 || s.Responses != 0 {
		t.Fatal("stale network", s)
	}
	obs := c.TelegramObserver(netip.MustParseAddr("149.154.167.28"))
	c.ClearLog()
	obs(TelegramConnected, nil)
	if c.Snapshot().Telegram.Established != 0 {
		t.Fatal("stale after clear")
	}
}

func TestMobileAutomaticBudget(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var calls atomic.Int32
		p := &mobilePlatform{wake: make(chan struct{}, 1), check: func(probe context.Context, _, _ string, _ bool) Probe {
			calls.Add(1)
			<-probe.Done()
			return Probe{Failure: "cancelled"}
		}}
		c := open(ctx, dir, p)
		defer c.Stop(true)
		c.MobileNetwork("link")
		cfg := Defaults()
		cfg.Local = true
		if err := c.Save(c.State().Revision, cfg); err != nil {
			t.Fatal(err)
		}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(4*time.Minute + time.Second)
		synctest.Wait()
		state := c.State()
		if state.Testing != "" || state.Background || state.Done != state.Total || calls.Load() != 3 {
			t.Fatal(state, calls.Load())
		}
		time.Sleep(50 * time.Minute)
		synctest.Wait()
		if calls.Load() != 3 {
			t.Fatal("unexpected background sweep")
		}
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		if c.State().Testing == "" || calls.Load() != 6 {
			t.Fatal("hourly sweep did not resume")
		}
	})
}

func TestMobileStopBeforeTLSOnly(t *testing.T) {
	var attempts atomic.Int32
	p := &mobilePlatform{features: DeviceFeatures{true, true}, wake: make(chan struct{}, 1), check: func(_ context.Context, host, mode string, q bool) Probe {
		if q || host != "web.telegram.org" {
			return Probe{OK: true, MS: 1}
		}
		attempts.Add(1)
		return Probe{Stage: "tcp", Failure: "timeout", paths: &IPResults{IPv4: FamilyStats{Attempts: 1, Failure: "timeout", Stage: "tcp"}}}
	}}
	c := open(t.Context(), t.TempDir(), p)
	defer c.Stop(true)
	c.MobileNetwork("link")
	cfg := Defaults()
	cfg.Local = true
	if err := c.Save(c.State().Revision, cfg); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.data.Networks[c.net] = map[string]Result{"telegram": {Choice: "bye-record-1"}}
	c.mu.Unlock()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	d := waitTest(t, c)
	r := d.Results["telegram"]
	if d.WebStatus["telegram"] != (WebStatus{"unavailable", "failed"}) || !r.WebClients || r.Fresh != 3 {
		t.Fatal(d.WebStatus)
	}
	if !r.TCPUnavailable || attempts.Load() != 6 || r.Choice != "bye-record-1" || d.Done != d.Total || len(d.Results) != 6 || d.Results["quic:telegram"].TCPUnavailable {
		t.Fatal("automatic", d.State, r.Choice, attempts.Load())
	}
	log := c.LogReport("1", 0)
	if !slices.ContainsFunc(log.Events, func(e LogEvent) bool { return e.Event == "tcp_unavailable" && e.Service == "telegram_web" }) || !slices.ContainsFunc(log.Matrix, func(m Measurement) bool { return m.Target == 3 && m.IP != nil && m.IP.IPv4.Attempts == 2 }) {
		t.Fatal("missing diagnostic")
	}
	attempts.Store(0)
	if err := c.Test("telegram", false); err != nil {
		t.Fatal(err)
	}
	d = waitTest(t, c)
	if attempts.Load() != 106 || len(d.Results["telegram"].Scores) != 53 || d.Done != d.Total {
		t.Fatal("manual catalog", attempts.Load())
	}
	for _, stage := range []string{"http", "tls", "quic", "dns"} {
		h := HostScore{Total: 2}
		for range 2 {
			h.recordIP(Probe{Stage: stage, Failure: "timeout"})
		}
		if noTCPPath([]Score{{Hosts: []HostScore{h}}}) {
			t.Fatal("wrong cutoff", stage)
		}
	}
}
