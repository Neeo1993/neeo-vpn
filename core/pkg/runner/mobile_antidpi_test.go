package runner

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
)

func TestAndroidLocalLifecycle(t *testing.T) {
	m, b := setupSelection(t)
	saved := m.GetConfig()
	m.dpi = antidpi.NewMobile(m.lifeCtx, m.DataDir())
	starts, stops := 0, 0
	denied := true
	m.SetAndroidHooks(&AndroidHooks{
		BeforeStart: func(context.Context) error {
			if denied {
				return errors.New("permission denied")
			}
			starts++
			m.AndroidNetworkChanged("link")
			return nil
		},
		AfterStop: func() { stops++ },
	})
	d := m.dpi.Snapshot()
	d.Config.Local, d.Config.Auto, d.Config.Managed = true, false, false
	if err := m.dpi.Save(d.Revision, d.Config); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context()); err == nil || m.dpi.State().Running || b.starts != 0 {
		t.Fatal("permission denial")
	}
	denied = false
	b.failStarts = 1
	if _, err := m.Start(t.Context()); err == nil || m.dpi.State().Running || stops != 1 {
		t.Fatal("TUN failure")
	}
	if _, err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	st, err := m.Start(t.Context())
	if err != nil || st.State != engine.StateConnected || ActiveRouteLabel(st, saved) != "AntiDPI" || starts != 2 || b.starts != 2 || m.applied().State != engine.StateDisconnected {
		t.Fatal(st, err)
	}
	if strings.Contains(b.plan, "proxy") || !strings.Contains(b.plan, "gvisor") || !strings.Contains(b.plan, `"dns_mode":"disabled"`) || !strings.Contains(b.plan, `"mtu":9000`) {
		t.Fatal(b.plan)
	}
	mux := uiMux(m, true)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/antidpi", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"mobile":true`) || strings.Contains(rec.Body.String(), "vless://") {
		t.Fatal("mobile snapshot", rec.Code)
	}
	m.dpi.TelegramObserver(netip.MustParseAddr("149.154.167.28"))(antidpi.TelegramConnected, nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/antidpi/report", nil))
	var log antidpi.LogReport
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &log) != nil || log.Platform != "android" || log.Telegram == nil || log.Telegram.Established != 1 || !log.Running || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing Android log")
	}
	m.ClearLogs()
	if log := m.dpi.LogReport("1", 0); len(log.Events) != 0 || log.Telegram.Established != 0 {
		t.Fatal("clear")
	}
	d = m.dpi.Snapshot()
	d.Config.Local = false
	raw, _ := json.Marshal(map[string]any{"action": "save", "config": d.Config, "revision": d.Revision})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/antidpi", strings.NewReader(string(raw))))
	if rec.Code == 200 || !m.dpi.State().Local {
		t.Fatal("changed mode during local routing")
	}
	if _, err = m.Stop(); err != nil || b.stops != 1 || stops != 2 || m.dpi.State().Running {
		t.Fatal("stop", err)
	}
	if m.GetConfig().desired() != saved.desired() {
		t.Fatal("saved VPN selection changed")
	}
	if err = m.dpi.Save(d.Revision, d.Config); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Start(t.Context()); err != nil || !strings.Contains(b.plan, "proxy") {
		t.Fatal("normal VPN did not start", err)
	}
	_, _ = m.Stop()
}

func TestAndroidLocalWithoutServers(t *testing.T) {
	m, b := selectionManager(t, t.TempDir())
	m.dpi = antidpi.NewMobile(m.lifeCtx, m.DataDir())
	m.androidMode = true
	m.androidHooks = &AndroidHooks{BeforeStart: func(context.Context) error { return nil }, AfterStop: func() {}}
	d := m.dpi.Snapshot()
	d.Config.Local = true
	if err := m.dpi.Save(d.Revision, d.Config); err != nil {
		t.Fatal(err)
	}
	if started, err := m.AutoConnectIfEnabled(t.Context()); !started || err != nil || b.starts != 1 || !m.dpi.State().Running {
		t.Fatal(started, err)
	}
}

func TestTelegramRouteAPI(t *testing.T) {
	m, b := selectionManager(t, t.TempDir())
	m.dpi = antidpi.NewMobile(m.lifeCtx, m.DataDir())
	m.androidMode = true
	m.androidHooks = &AndroidHooks{BeforeStart: func(context.Context) error { return nil }, AfterStop: func() {},
		RouteNetwork: func(int) string { return "wifi:do-not-export" }, RouteProtect: func(int) bool { return false }}
	m.AndroidNetworkChanged("link")
	cfg := m.dpi.Snapshot().Config
	cfg.Local, cfg.Auto, cfg.Managed = true, false, false
	if err := m.dpi.Save(m.dpi.State().Revision, cfg); err != nil {
		t.Fatal(err)
	}
	mux := uiMux(m, true)
	post := func(raw string, code int) {
		t.Helper()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/antidpi", strings.NewReader(raw)))
		if rec.Code != code || strings.Contains(rec.Body.String(), "do-not-export") {
			t.Fatal("route response", rec.Code)
		}
	}
	post(`{"action":"route-start"}`, 409)
	if _, err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	post(`{"action":"route-start","address":"127.0.0.1"}`, 400)
	post(`{"action":"route-start"}`, 200)
	post(`{"action":"route-start"}`, 409)
	post(`{"action":"route-off","run":1}`, 409)
	post(`{"action":"route-cancel","run":1}`, 200)
	post(`{"action":"route-start"}`, 200)
	post(`{"action":"route-off","run":1}`, 409)
	post(`{"action":"route-cancel","run":1}`, 409)
	if b.stops != 0 || !m.dpi.State().Running || m.dpi.State().Route.Phase != "waiting" {
		t.Fatal("stale action stopped session")
	}
	m.ClearLogs()
	post(`{"action":"route-off","run":2}`, 409)
	if _, err := m.Stop(); err != nil {
		t.Fatal(err)
	}
}
