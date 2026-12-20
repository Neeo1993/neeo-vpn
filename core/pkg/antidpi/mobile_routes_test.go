package antidpi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// All destinations here are metadata. No probe leaves the process.
func routeFixture(t *testing.T, dir string) *Controller {
	t.Helper()
	c := open(t.Context(), dir, &mobilePlatform{wake: make(chan struct{}, 1)})
	cfg := Defaults()
	cfg.Local, cfg.Managed, cfg.Auto = true, false, false
	c.MobileNetwork("link")
	if err := c.Save(c.State().Revision, cfg); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTelegramRouteComparison(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		c := routeFixture(t, dir)
		defer c.Stop(true)
		a := netip.MustParseAddrPort("149.154.167.28:443")
		b := netip.MustParseAddrPort("[2001:b28:f23d::1234]:5222")
		var count atomic.Int32
		ok := func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
			if addr != a && addr != b {
				t.Error("wrong target")
			}
			if _, deadline := ctx.Deadline(); !deadline {
				t.Error("unbounded dial")
			}
			count.Add(1)
			conn, peer := net.Pipe()
			peer.Close()
			return conn, nil
		}
		failed := func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
			if addr != a && addr != b {
				t.Error("wrong target")
			}
			count.Add(1)
			return nil, &net.OpError{Op: "dial", Net: "secret-network", Err: syscall.ETIMEDOUT}
		}
		h := RouteHooks{Network: func(int) string { return "wifi:private-handle" }, Protect: func(int) bool { return true }, direct: ok, bound: ok}
		if c.ObserveRoute(a, failed) != nil {
			t.Fatal("captured without opt in")
		}
		if err := c.BeginRouteCheck(t.Context(), h); err != nil {
			t.Fatal(err)
		}
		id := c.State().Route.ID
		if c.BeginRouteCheck(t.Context(), h) == nil || c.ConfirmRoute(id) == nil {
			t.Fatal("concurrent or premature stop")
		}
		for _, bad := range []string{"127.0.0.1:443", "8.8.8.8:443", "149.154.167.28:22"} {
			if c.ObserveRoute(netip.MustParseAddrPort(bad), failed) != nil {
				t.Fatal("unexpected target")
			}
		}
		complete := c.ObserveRoute(a, failed)
		complete(syscall.ECONNREFUSED)
		complete(nil)
		if c.ObserveRoute(a, failed) != nil {
			t.Fatal("duplicate target")
		}
		c.ObserveRoute(b, ok)(errors.Join(syscall.ECONNRESET, errors.New("private details")))
		synctest.Wait()
		first := c.State().Route
		if first.Phase != "ready" || len(first.Rows) != 2 || count.Load() != 6 || !c.State().Running || first.Rows[0].App.Errno != int(syscall.ECONNREFUSED) {
			t.Fatal(first, count.Load())
		}
		if c.ConfirmRoute(id+1) == nil || c.ConfirmRoute(id) != nil {
			t.Fatal("confirmation")
		}
		c.Stop(false)
		c.FinishRouteStop(id, true)
		synctest.Wait()
		d := c.LogReport("1", 0)
		if d.Route.Phase != "done" || d.Running || count.Load() != 8 || first.Rows[0].Off != nil || c.route != nil {
			t.Fatalf("bad publication %+v", d.Route)
		}
		if d.Route.Rows[0].Verdict != "engine" || d.Route.Rows[1].Verdict != "app" || d.Route.Rows[0].Engine.Failure != "timeout" {
			t.Fatal(d.Route.Rows)
		}
		raw, _ := json.Marshal(d)
		for _, secret := range []string{"149.154.", "f23d", "private", "secret-network", "2001:b28"} {
			if strings.Contains(string(raw), secret) {
				t.Fatal("private data in report")
			}
		}
		c.ClearLog()
		if c.State().Route != nil || c.LogReport("1", 0).Route != nil {
			t.Fatal("report retained after clear")
		}
	})
}

func TestTelegramRouteLifetime(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		c := routeFixture(t, dir)
		defer c.Stop(true)
		a := netip.MustParseAddrPort("149.154.167.28:80")
		fail := func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, syscall.ECONNREFUSED }
		h := RouteHooks{Network: func(int) string { return "cellular:opaque" }, Protect: func(int) bool { return true }, direct: fail, bound: fail}
		begin := func() uint64 {
			if err := c.BeginRouteCheck(t.Context(), h); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			return c.State().Route.ID
		}
		begin()
		time.Sleep(61 * time.Second)
		synctest.Wait()
		if c.State().Route.Phase != "empty" {
			t.Fatal(c.State().Route)
		}
		id := begin()
		late := c.ObserveRoute(a, fail)
		if c.CancelRoute(id) != nil {
			t.Fatal("cancel")
		}
		begin()
		late(nil)
		c.MobileNetwork("changed")
		synctest.Wait()
		if c.State().Route.Phase != "changed" || c.route != nil {
			t.Fatal("network change")
		}
		begin()
		c.ObserveRoute(a, fail)(syscall.ECONNREFUSED)
		synctest.Wait()
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if c.State().Route.Phase != "ready" || len(c.State().Route.Rows) != 1 {
			t.Fatal("single family")
		}
		time.Sleep(4 * time.Minute)
		synctest.Wait()
		if c.State().Route.Phase != "expired" || c.route != nil {
			t.Fatal("address retained")
		}
		begin()
		c.ClearLog()
		synctest.Wait()
		if c.State().Route != nil {
			t.Fatal("late callback after clear")
		}
		begin()
		c.Stop(false)
		synctest.Wait()
		if c.State().Route.Phase != "interrupted" {
			t.Fatal("unconfirmed stop")
		}
	})
}

func TestTelegramRouteBinding(t *testing.T) {
	// Local sockets only. Neither failure may fall back to a normal connection.
	r := routeRun{ctx: t.Context(), network: "wifi:local", hooks: RouteHooks{
		Network: func(int) string { return "" }, Protect: func(int) bool { return false },
	}}
	dst := netip.MustParseAddrPort("127.0.0.1:1")
	if v := r.check(dst, nil, true); v.Failure != "protect" || v.Bind != "" {
		t.Fatal(v)
	}
	r.hooks.Protect = func(int) bool { return true }
	if v := r.check(dst, nil, true); v.Protect != "ok" || v.Failure != "bind" {
		t.Fatal(v)
	}
}

func TestTelegramRouteVerdicts(t *testing.T) {
	yes := RouteSample{OK: true}
	no := RouteSample{Failure: "timeout"}
	for _, v := range []struct {
		off, direct, bound, engine, app RouteSample
		verdict                         string
	}{
		{yes, yes, yes, no, no, "engine"}, {yes, no, yes, no, no, "interface"}, {yes, no, no, no, no, "tun"},
		{yes, yes, yes, yes, no, "app"}, {yes, yes, yes, yes, yes, "connected"}, {no, no, no, no, no, "unreachable"},
		{no, yes, yes, yes, no, "mixed"}, {yes, yes, RouteSample{Bind: "failed"}, no, no, "incomplete"},
	} {
		got := routeVerdict(RouteRow{Off: &v.off, Direct: v.direct, Bound: v.bound, Engine: v.engine, App: v.app})
		if got != v.verdict {
			t.Fatal(got, v.verdict)
		}
	}
}
