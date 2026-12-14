package runner

import (
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
)

func TestStressLifecycle(t *testing.T) {
	if os.Getenv("NEEO_STRESS") != "1" {
		t.Skip("set NEEO_STRESS=1")
	}
	m, b := setupSelection(t)
	ctx := t.Context()
	if _, err := m.SetRoutingMode(ctx, "proxy"); err != nil {
		t.Fatal(err)
	}
	sample := func(label string) {
		runtime.GC()
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		t.Logf("metric: %s heap_bytes=%d goroutines=%d", label, mem.HeapAlloc, runtime.NumGoroutine())
	}
	sample("before")
	start := time.Now()
	for range 1000 {
		if _, err := m.Start(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("metric: 1000 connect/disconnect %s", time.Since(start))
	sample("disconnected")
	if _, err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	nodes := m.Nodes()
	start = time.Now()
	for i := range 500 {
		n := nodes[(i+1)%2]
		st, err := m.SelectNode(ctx, n.ID)
		if err != nil || st.ActiveNodeID != n.ID {
			t.Fatalf("switch %d: %v", i, err)
		}
	}
	t.Logf("metric: 500 switches %s", time.Since(start))
	if b.starts != 1501 || b.stops != 1500 {
		t.Fatalf("unexpected lifecycle %d/%d", b.starts, b.stops)
	}
	sample("connected")
	if _, err := m.Stop(); err != nil {
		t.Fatal(err)
	}
	bus := m.orch.Logs()
	start = time.Now()
	for range 100000 {
		bus.Ingest("INFO", "sing-box", "[111 3ms] outbound/vless[proxy]: outbound connection to example.test:443")
	}
	if got := bus.Counts().Proxy; got != 800 {
		t.Fatal("unbounded logs", got)
	}
	t.Logf("metric: 100000 logs %s", time.Since(start))
	sample("after")
	if m.applied().State != engine.StateDisconnected || m.pending != nil || m.recovery != nil {
		t.Fatal("leftover session")
	}
}

func TestStressSubscriptions(t *testing.T) {
	if os.Getenv("NEEO_STRESS") != "1" {
		t.Skip("set NEEO_STRESS=1")
	}
	m, _ := setupSelection(t)
	cfg := m.GetConfig()
	cfg.SubscriptionURLs = []string{"https://example.test/servers"}
	cfg.ManualNodeURIs = nil
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	var fixture strings.Builder
	for i := range 10000 {
		fmt.Fprintf(&fixture, "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:%d?security=tls&type=tcp#Test%d\n", 1000+i, i)
	}
	body := fixture.String()
	m.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return textResponse(r, body), nil
	})}
	ctx := t.Context()
	refresh := func(size int) {
		nodes, _, err := m.RefreshNodes(ctx)
		if err != nil || len(nodes) != size {
			t.Errorf("nodes=%d want %d err=%v", len(nodes), size, err)
		}
	}
	start := time.Now()
	refresh(10000)
	t.Logf("metric: 10000 nodes %s", time.Since(start))
	start = time.Now()
	for range 3 {
		refresh(10000)
	}
	t.Logf("metric: 3 identical refreshes %s", time.Since(start))
	body = strings.Join(strings.SplitN(body, "\n", 101)[:100], "\n")
	start = time.Now()
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 100 {
			refresh(100)
		}
	})
	wg.Go(func() {
		for range 20 {
			if _, err := m.RefreshConfigProfile(ctx, "one"); err != nil {
				t.Error(err)
				return
			}
		}
	})
	wg.Wait()
	t.Logf("metric: 100 subscription and 20 profile refreshes %s", time.Since(start))
	if len(m.Nodes()) != 100 || m.GetConfig().ActiveConfigID != "one" {
		t.Fatal("lost published state")
	}
}
