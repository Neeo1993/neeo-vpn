package runner

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
)

type diagnosticTunnel struct {
	testTunnel
	calls atomic.Int32
}

func (d *diagnosticTunnel) DialProxy(context.Context, string, string) (net.Conn, error) {
	d.calls.Add(1)
	return nil, errors.New("private-backend-detail")
}
func TestAntiDPIDiagnosticsScope(t *testing.T) {
	b := new(diagnosticTunnel)
	m, e := NewManager(t.TempDir(), engine.NewOrchestrator(b, nil))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(m.Close)
	if m.dpi == nil {
		m.dpi = &antidpi.Controller{}
	}
	cfg := m.GetConfig()
	cfg.AutoCheckUpdates = false
	cfg.ManualNodeURIs = []string{nodeA}
	cfg.RoutingMode = "proxy"
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	handler := uiMux(m, false)
	const route = "/api/antidpi/diagnostics"
	check := func(method, path string, status int) antidpi.Report {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		if w.Code != status {
			t.Fatalf("unexpected status: %d", w.Code)
		}
		var result antidpi.Report
		if status == 200 {
			body := w.Body.String()
			for _, s := range []string{"private-backend-detail", "Alpha", "192.0.2.1", "vless://", "example.org", "source_id", "active_node"} {
				if strings.Contains(body, s) {
					t.Fatal("diagnostics exposed private data")
				}
			}
			if e := json.Unmarshal(w.Body.Bytes(), &result); e != nil {
				t.Fatal(e)
			}
		}
		return result
	}
	check(http.MethodGet, route, 405)
	check(http.MethodPost, route+"?url=example.org", 400)
	for _, tc := range []struct {
		method, path string
		want         int
	}{{"GET", "/api/antidpi/report", 200}, {"POST", "/api/antidpi/report", 405}, {"GET", "/api/antidpi/report?host=private", 400}} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(tc.method, tc.path, nil))
		if recorder.Code != tc.want || b.calls.Load() != 0 || strings.Contains(recorder.Body.String(), "192.0.2.1") {
			t.Fatal("passive log", recorder.Code)
		}
	}
	if r := check(http.MethodPost, route, 200); r.Outcome != "inactive" || b.calls.Load() != 0 {
		t.Fatal("probed an inactive connection")
	}
	if _, err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.Stop() })
	r := check(http.MethodPost, route, 200)
	if r.Outcome != "failed" || len(r.Checks) != 2 || b.calls.Load() != 2 || r.Checks[0].Failure != "other" {
		t.Fatal("unexpected proxy test", r)
	}
	if b.starts != 1 || b.stops != 0 {
		t.Fatal("diagnostics restarted the tunnel")
	}
}
