package runner

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

func subscriptionManager(t *testing.T) (*Manager, *testTunnel) {
	t.Helper()
	m, b := selectionManager(t, t.TempDir())
	cfg := m.GetConfig()
	cfg.AutoCheckUpdates = false
	cfg.SubscriptionURLs = []string{"https://example.test/servers"}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	m.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(nodeA))}, nil
	})}
	if nodes, _, err := m.RefreshNodes(t.Context()); err != nil || len(nodes) != 1 {
		t.Fatalf("fetch %v", err)
	}
	return m, b
}

func TestDeleteLastSourceOfflineAndRestart(t *testing.T) {
	for _, source := range []string{"manual", "subscription"} {
		t.Run(source, func(t *testing.T) {
			var m *Manager
			if source == "manual" {
				m, _ = setupSelection(t)
			} else {
				m, _ = subscriptionManager(t)
			}
			if _, err := m.SelectNode(t.Context(), m.Nodes()[0].ID); err != nil {
				t.Fatal(err)
			}
			stale, err := os.ReadFile(m.nodesCacheFilePath())
			if err != nil {
				t.Fatal(err)
			}
			cfg := m.GetConfig()
			cfg.ManualNodeURIs = nil
			cfg.SubscriptionURLs = nil
			if err := m.SaveConfig(cfg); err != nil {
				t.Fatal(err)
			}
			cfg = diskSettings(t, m)
			if cfg.ActiveNodeID != "" || cfg.ActiveNodeSourceID != "" || cfg.ActiveNodeName != "" || !cfg.NodeSelectionRequired || len(m.Nodes()) != 0 {
				t.Fatal("deleted selection retained")
			}
			if _, err := os.Stat(m.nodesCacheFilePath()); !os.IsNotExist(err) {
				t.Fatalf("stale cache %v", err)
			}
			if nodes, _, err := m.RefreshNodes(t.Context()); err != nil || len(nodes) != 0 {
				t.Fatal("empty refresh failed")
			}
			// Simulate an interrupted deletion between saving settings and deleting cache.
			if err := os.WriteFile(m.nodesCacheFilePath(), stale, 0600); err != nil {
				t.Fatal(err)
			}
			r, b := selectionManager(t, m.DataDir())
			if len(r.Nodes()) != 0 {
				t.Fatal("stale nodes restored")
			}
			if started, err := r.AutoConnectIfEnabled(t.Context()); err != nil || started || b.starts != 0 {
				t.Fatal("reconnected to deleted node")
			}
			if _, err := os.Stat(r.nodesCacheFilePath()); !os.IsNotExist(err) {
				t.Fatal("stale file survived startup")
			}
		})
	}
}

func TestDeleteDuringRefresh(t *testing.T) {
	m, b := subscriptionManager(t)
	if _, err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	fetching, release := make(chan struct{}), make(chan struct{})
	m.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		close(fetching)
		select {
		case <-release:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(nodeA))}, nil
	})}
	done := make(chan error, 1)
	go func() { _, _, err := m.RefreshNodes(t.Context()); done <- err }()
	<-fetching
	cfg := m.GetConfig()
	cfg.SubscriptionURLs = nil
	cfg.ManualNodeURIs = []string{nodeB}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err == nil {
		t.Error("outdated refresh reported success")
	}
	if b.plan != "" || len(m.Nodes()) != 1 || m.Nodes()[0].Name != "Beta" || !m.GetConfig().NodeSelectionRequired {
		t.Fatal("source deletion lost")
	}
	restarted, _ := selectionManager(t, m.DataDir())
	if len(restarted.Nodes()) != 1 || restarted.Nodes()[0].Name != "Beta" {
		t.Fatal("stale nodes on disk")
	}
}

func TestOfflineRefreshPreservesPublishedNodes(t *testing.T) {
	m, _ := subscriptionManager(t)
	first := m.Nodes()
	if _, err := m.SelectNode(t.Context(), first[0].ID); err != nil {
		t.Fatal(err)
	}
	initial, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	m.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("offline") })}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 30 {
				for _, nodes := range []any{first, m.Nodes(), m.GetConfig()} {
					if _, err := json.Marshal(nodes); err != nil {
						t.Error(err)
					}
				}
			}
		})
		wg.Go(func() {
			for range 10 {
				nodes, warnings, err := m.RefreshNodes(t.Context())
				if err != nil || len(warnings) == 0 || len(nodes) != 1 || nodes[0].ID != first[0].ID || nodes[0].SourceID != first[0].SourceID {
					t.Errorf("offline refresh lost cache %v", err)
				}
			}
		})
	}
	wg.Wait()
	after, _ := json.Marshal(first)
	if string(initial) != string(after) {
		t.Fatal("published nodes mutated")
	}
	r, _ := selectionManager(t, m.DataDir())
	if len(r.Nodes()) != 1 || r.GetConfig().ActiveNodeID != first[0].ID {
		t.Fatal("offline cache did not survive restart")
	}
}

func TestStopDuringInitialFetch(t *testing.T) {
	m, b := selectionManager(t, t.TempDir())
	cfg := m.GetConfig()
	cfg.SubscriptionURLs = []string{"https://example.test/servers"}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	fetching, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	m.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			close(fetching)
		}
		<-release
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(nodeA))}, nil
	})}
	done := make(chan error, 1)
	go func() { _, err := m.Start(t.Context()); done <- err }()
	<-fetching
	if _, err := m.Stop(); err != nil {
		t.Error(err)
	}
	close(release)
	if err := <-done; err == nil || b.starts != 0 {
		t.Error("late start overrode Stop")
	}
}

func TestSimultaneousRefreshSharesOneDownload(t *testing.T) {
	m, _ := subscriptionManager(t)
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		m.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			<-release
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(nodeB))}, nil
		})}
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				nodes, _, err := m.RefreshNodes(t.Context())
				if err != nil || len(nodes) != 1 || nodes[0].Name != "Beta" {
					t.Errorf("shared result: %v", err)
				}
			})
		}
		synctest.Wait()
		close(release)
		wg.Wait()
		if calls.Load() != 1 {
			t.Fatalf("got %d downloads, want 1", calls.Load())
		}
	})
}

func TestRefreshRebindsOnlyFutureSelection(t *testing.T) {
	m, b := subscriptionManager(t)
	old, err := m.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	rotated := strings.Replace(nodeA, "192.0.2.1", "192.0.2.3", 1)
	m.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(rotated))}, nil
	})}
	nodes, _, err := m.RefreshNodes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	st, _, _ := m.Status()
	cfg := diskSettings(t, m)
	if b.starts != 1 || st.ActiveNodeID != old.ActiveNodeID || cfg.ActiveNodeID == old.ActiveNodeID || cfg.ActiveNodeID != nodes[0].ID || st.ActiveNodeSourceID != cfg.ActiveNodeSourceID {
		t.Fatal("refresh confused the live server with the next selection")
	}
	if _, err := m.Stop(); err != nil {
		t.Fatal(err)
	}
	st, err = m.Start(t.Context())
	if err != nil || st.ActiveNodeID != cfg.ActiveNodeID {
		t.Fatal("did not connect to refreshed server")
	}
}

func TestIdenticalRefreshKeepsCacheAndRepairsDamage(t *testing.T) {
	m, _ := subscriptionManager(t)
	path := m.nodesCacheFilePath()
	previous, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	refresh := func() {
		t.Helper()
		if _, _, err := m.RefreshNodes(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	refresh()
	if current, err := os.Stat(path); err != nil || !os.SameFile(previous, current) {
		t.Fatal("unchanged cache rewritten")
	}
	for _, damage := range []func() error{
		func() error { return os.WriteFile(path, []byte("["), 0600) },
		func() error { return os.Remove(path) },
	} {
		if err := damage(); err != nil {
			t.Fatal(err)
		}
		refresh()
		if data, err := os.ReadFile(path); err != nil || !json.Valid(data) || !strings.Contains(string(data), "Alpha") {
			t.Fatal("cache not repaired")
		}
	}
}
