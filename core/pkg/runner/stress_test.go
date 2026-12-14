package runner

import (
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
)

func TestStressLifecycle(t *testing.T) {
	if os.Getenv("NEEO_STRESS") != "1" {
		t.Skip("set NEEO_STRESS=1")
	}
	b := &recoveryBackend{testTunnel: testTunnel{}}
	b.online.Store(true)
	orch := engine.NewOrchestrator(b, nil)
	m, err := NewManager(t.TempDir(), orch)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.Stop()
		m.Close()
	})
	cfg := m.GetConfig()
	cfg.AutoCheckUpdates = false
	cfg.ManualNodeURIs = []string{nodeA, nodeB}
	cfg.RoutingMode = "proxy"
	cfg.Configs = []ConfigProfile{{ID: "one", Name: "One", RawCache: "[Rule]\nFINAL,PROXY"}}
	cfg.ActiveConfigID = "one"
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	sample := func(label string) int {
		runtime.GC()
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		g := runtime.NumGoroutine()
		t.Logf("metric: %s heap_bytes=%d goroutines=%d", label, mem.HeapAlloc, g)
		return g
	}
	beforeG := sample("before")
	start := time.Now()
	for range 500 {
		if _, err := m.Start(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("metric: 500 connect/disconnect (with recovery watcher) %s", time.Since(start))
	sample("disconnected")
	if _, err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	nodes := m.Nodes()
	start = time.Now()
	for i := range 300 {
		n := nodes[(i+1)%2]
		st, err := m.SelectNode(ctx, n.ID)
		if err != nil || st.ActiveNodeID != n.ID {
			t.Fatalf("switch %d: %v", i, err)
		}
	}
	t.Logf("metric: 300 switches %s", time.Since(start))
	if b.starts != 801 || b.stops != 800 {
		t.Fatalf("unexpected lifecycle %d/%d", b.starts, b.stops)
	}
	// Concurrent Start/Stop/SelectNode/SaveConfig + LogBus contention under -race.
	bus := m.orch.Logs()
	var conc sync.WaitGroup
	conc.Go(func() {
		for i := range 40 {
			_, _ = m.SelectNode(ctx, nodes[i%2].ID)
		}
	})
	conc.Go(func() {
		for range 25 {
			_, _ = m.Start(ctx)
			_, _ = m.Stop()
		}
	})
	conc.Go(func() {
		for range 25000 {
			bus.Ingest("INFO", "sing-box", "[111 3ms] outbound/vless[proxy]: outbound connection to example.test:443")
		}
	})
	conc.Go(func() {
		var cursor string
		var seq uint64
		for i := range 500 {
			d := bus.Since(cursor, seq)
			cursor, seq = d.Cursor, d.Seq
			if i%100 == 0 {
				_ = bus.FormatDebugReport(m.applied(), "", "")
				bus.PruneOlderThan(time.Now().Add(-time.Hour))
			}
		}
	})
	conc.Wait()
	sample("after-concurrent")
	if _, err := m.Stop(); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	for range 50000 {
		bus.Ingest("INFO", "sing-box", "[111 3ms] outbound/vless[proxy]: outbound connection to example.test:443")
	}
	if got := bus.Counts().Proxy; got != 800 {
		t.Fatal("unbounded logs", got)
	}
	t.Logf("metric: 50000 logs %s", time.Since(start))
	m.Close()
	time.Sleep(20 * time.Millisecond)
	afterG := sample("after")
	if afterG > beforeG+12 {
		t.Fatalf("goroutine leak suspected: before=%d after=%d", beforeG, afterG)
	}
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
	var bodyA, bodyB atomic.Value
	bodyA.Store(fixture.String())
	bodyB.Store(fixture.String())
	var toggle atomic.Uint64
	m.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if toggle.Add(1)%2 == 0 {
			return textResponse(r, bodyB.Load().(string)), nil
		}
		return textResponse(r, bodyA.Load().(string)), nil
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
	smallA := strings.Join(strings.SplitN(fixture.String(), "\n", 101)[:100], "\n")
	smallB := strings.Replace(smallA, "#Test0", "#Test0-alt", 1)
	bodyA.Store(smallA)
	bodyB.Store(smallB)
	start = time.Now()
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 50 {
			refresh(100)
		}
	})
	wg.Go(func() {
		for range 50 {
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
	t.Logf("metric: 100 concurrent subscription and 20 profile refreshes %s", time.Since(start))
	if len(m.Nodes()) != 100 || m.GetConfig().ActiveConfigID != "one" {
		t.Fatal("lost published state")
	}
}
