package runner

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
)

func textResponse(r *http.Request, s string) *http.Response {
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(s)), Request: r}
}

// Hold the first download until a second operation has finished. No sleeps or
// outside network connections are needed to reproduce the publication order.
func delayedResponse(t *testing.T, run func() error, during func(), started chan struct{}, release chan struct{}) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- run() }()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("download never started: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("download timed out")
	}
	func() {
		defer close(release)
		during()
	}()
	return <-done
}

func TestStartRechecksPreparedConfig(t *testing.T) {
	for _, change := range []string{"node", "remove", "remove-auto", "mode", "profile", "split", "theme", "stop", "reload"} {
		t.Run(change, func(t *testing.T) {
			m, backend := setupSelection(t)
			ctx := t.Context()
			cfg := m.GetConfig()
			cfg.Configs[0].RawCache = "[Rule]\nRULE-SET,https://example.test/a,DIRECT\nFINAL,PROXY\n"
			if change == "reload" {
				cfg.RoutingMode = "proxy"
			}
			if err := m.SaveConfig(cfg); err != nil {
				t.Fatal(err)
			}
			if _, err := m.SelectNode(ctx, m.Nodes()[0].ID); err != nil {
				t.Fatal(err)
			}
			if change == "reload" {
				if _, err := m.Start(ctx); err != nil {
					t.Fatal(err)
				}
			}
			started, release := make(chan struct{}), make(chan struct{})
			m.cache.DirectClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				close(started)
				<-release
				return textResponse(r, "DOMAIN,example.test\n"), nil
			})}
			var want UserConfig
			err := delayedResponse(t, func() error {
				switch change {
				case "remove-auto":
					_, err := m.AutoConnectIfEnabled(ctx)
					return err
				case "reload":
					_, err := m.SetRoutingMode(ctx, "config")
					return err
				default:
					_, err := m.Start(ctx)
					return err
				}
			}, func() {
				var err error
				switch change {
				case "node", "reload":
					_, err = m.SelectNode(ctx, m.Nodes()[1].ID)
				case "remove", "remove-auto":
					var confirmed string
					err = m.saveConfig(ctx, UserConfig{}, &confirmed, &settingsPatch{SourceEdit: &sourceEdit{Remove: sourceKey("manual", nodeA)}})
				case "mode":
					_, err = m.SetRoutingMode(ctx, "direct")
				case "profile":
					_, err = m.SelectConfigProfile(ctx, "two")
				case "split", "theme":
					cfg := m.GetConfig()
					if change == "theme" {
						cfg.Theme = "dark"
					} else {
						cfg.SplitTunnelMode = "exclude"
						cfg.SplitTunnelProcesses = []string{"example.exe"}
					}
					err = m.SaveConfig(cfg)
				case "stop":
					_, err = m.Stop()
				}
				if err != nil {
					t.Error(err)
				}
				want = diskSettings(t, m)
			}, started, release)
			got := diskSettings(t, m)
			st := m.orch.Status()
			if change == "theme" {
				if err != nil || backend.starts != 1 || got.Theme != "dark" {
					t.Fatalf("unrelated change interrupted start: %v", err)
				}
				return
			}
			if err == nil || !sameConnectionSettings(got, want) || !sameConnectionSettings(m.GetConfig(), want) {
				t.Fatal("late start overrode a committed edit")
			}
			if change == "reload" {
				if backend.starts != 2 || st.State != engine.StateConnected || st.ActiveNodeName != "Beta" || st.RoutingMode != "proxy" {
					t.Fatal("lost the newer live connection")
				}
			} else if backend.starts != 0 || st.State != engine.StateDisconnected {
				t.Fatal("stale plan reached the backend")
			}
			if strings.HasPrefix(change, "remove") && (!got.NodeSelectionRequired || got.ActiveNodeID != "" || !got.AutoConnect) {
				t.Fatal("deleted node was selected again")
			}
		})
	}
}

func TestOverlappingSubscriptionRefresh(t *testing.T) {
	const a, b = "https://a.example.test/list", "https://b.example.test/list"
	for _, test := range []struct{ name, slow, fast, wantA string }{
		{"two-targets", a, b, "AlphaOld"},
		{"target-then-all", a, "", "AlphaNew"},
		{"all-then-target", "", a, "AlphaNew"},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, _ := selectionManager(t, t.TempDir())
			cfg := m.GetConfig()
			cfg.SubscriptionURLs = []string{a, b}
			cfg.AutoCheckUpdates = false
			if err := m.SaveConfig(cfg); err != nil {
				t.Fatal(err)
			}
			started, release := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			m.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				body := nodeB + "New"
				if r.URL.String() == a {
					body = nodeA + "New"
					if calls.Add(1) == 1 {
						close(started)
						<-release
						body = nodeA + "Old"
					}
				}
				return textResponse(r, body), nil
			})}
			refresh := func(url string) error {
				id := ""
				if url != "" {
					id = subscriptionSourceID(url)
				}
				_, _, err := m.RefreshSubscription(t.Context(), id)
				return err
			}
			if err := delayedResponse(t, func() error { return refresh(test.slow) }, func() {
				if err := refresh(test.fast); err != nil {
					t.Error(err)
				}
			}, started, release); err != nil {
				t.Fatal(err)
			}
			restarted, _ := selectionManager(t, m.DataDir())
			for _, mgr := range []*Manager{m, restarted} {
				nodes := mgr.Nodes()
				if len(nodes) != 2 || nodes[0].Name != test.wantA || nodes[1].Name != "BetaNew" {
					t.Fatal("newer subscription data lost")
				}
			}
		})
	}
}

func TestRefreshLeaderCancellation(t *testing.T) {
	m, _ := subscriptionManager(t)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var calls atomic.Int32
		started, release := make(chan struct{}), make(chan struct{})
		m.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if calls.Add(1) == 1 {
				close(started)
			}
			select {
			case <-release:
				return textResponse(r, nodeB), nil
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		})}
		var wg sync.WaitGroup
		wg.Go(func() {
			if _, _, err := m.RefreshNodes(ctx); !errors.Is(err, context.Canceled) {
				t.Error("leader should be cancelled")
			}
		})
		<-started
		wg.Go(func() {
			if nodes, _, err := m.RefreshNodes(t.Context()); err != nil || len(nodes) != 1 || nodes[0].Name != "Beta" {
				t.Error("waiter did not finish")
			}
		})
		synctest.Wait()
		cancel()
		synctest.Wait()
		close(release)
		wg.Wait()
		if calls.Load() != 1 {
			t.Fatal("duplicate refresh")
		}
	})
}

func TestDebugReportEscapedPassword(t *testing.T) {
	m, _ := setupSelection(t)
	cfg := m.GetConfig()
	cfg.ManualNodeURIs = []string{"trojan://synthetic%22testmarker@192.0.2.1:443#Sample"}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	report := m.DebugReport()
	if strings.Contains(report, "testmarker") || !strings.Contains(report, "Sample") {
		t.Fatal("expected a masked password and preserved node name")
	}
}

func TestDebugReportRedactsPathTokenSubscriptionURL(t *testing.T) {
	m, _ := setupSelection(t)
	cfg := m.GetConfig()
	const subURL = "https://panel.example/api/sub/PathSecretXYZ123"
	cfg.SubscriptionURLs = []string{subURL}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	m.orch.Logs().Ingest("WARN", "updater", "failed fetching "+subURL)
	report := m.DebugReport()
	if strings.Contains(report, "PathSecretXYZ123") {
		t.Fatalf("path-based subscription token leaked in debug report:\n%s", report)
	}
}

func TestGeoDownloadLeaderCancelPreservesWaiterStageDir(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := setupSelection(t)
		started := make(chan struct{})
		release := make(chan struct{})
		const dbURL = "https://geo.example/Country.mmdb"
		// Fake minimal valid MMDB? Even before MMDB validation, RefreshMMDB writes to stageDir;
		// check that the waiter fails with an MMDB format error (or succeeds), never ENOENT on stageDir!
		m.cache.DirectClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			close(started)
			<-release
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("not-a-mmdb")), Header: http.Header{}, Request: r}, nil
		})}
		cfg := m.GetConfig()
		leadCtx, leadCancel := context.WithCancel(t.Context())
		leadBuild, err := m.beginBuild(&cfg, accessFor(leadCtx, cfg))
		if err != nil {
			t.Fatal(err)
		}
		waitBuild, err := m.beginBuild(&cfg, accessFor(t.Context(), cfg))
		if err != nil {
			t.Fatal(err)
		}
		defer waitBuild.close()

		leadErr := make(chan error, 1)
		go func() {
			_, err := leadBuild.downloadDatabase(dbURL, "Country.mmdb")
			leadBuild.close()
			leadErr <- err
		}()
		<-started
		waitErr := make(chan error, 1)
		go func() {
			_, err := waitBuild.downloadDatabase(dbURL, "Country.mmdb")
			waitErr <- err
		}()
		synctest.Wait()
		leadCancel()
		if err := <-leadErr; !errors.Is(err, context.Canceled) {
			t.Fatalf("leader err = %v, want context.Canceled", err)
		}
		close(release)
		err = <-waitErr
		if err != nil && (errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "no such file or directory")) {
			t.Fatalf("waiter failed because leader deleted staging dir: %v", err)
		}
	})
}

func TestGeoForegroundRefreshDoesNotJoinStaleBackground(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := setupSelection(t)
		cfg := m.GetConfig()
		cfg.CountryMMDBURL = "https://geo.example/Country.mmdb"
		cfg.ASNMMDBURL = ""
		if err := m.SaveConfig(cfg); err != nil {
			t.Fatal(err)
		}
		var hits atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		m.cache.DirectClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			n := hits.Add(1)
			if n == 1 {
				close(started)
				<-release
			}
			return &http.Response{StatusCode: 500, Body: io.NopCloser(strings.NewReader("err")), Header: http.Header{}, Request: r}, nil
		})}
		bgDone := make(chan error, 1)
		go func() {
			_, err := m.changeRoutes(t.Context(), routeEdit{geo: true, background: true})
			bgDone <- err
		}()
		<-started
		// Mutate config while background geo refresh is in-flight.
		cfg = m.GetConfig()
		cfg.SplitTunnelMode = "exclude"
		if err := m.SaveConfig(cfg); err != nil {
			t.Fatal(err)
		}
		// Foreground refresh must run its own applyRoutes (not join bg's geoUpdates),
		// even while sharing the underlying geoFiles download.
		fgDone := make(chan error, 1)
		go func() {
			_, err := m.changeRoutes(t.Context(), routeEdit{geo: true, background: false})
			fgDone <- err
		}()
		synctest.Wait()
		close(release)
		<-bgDone
		fgErr := <-fgDone
		if errors.Is(fgErr, context.Canceled) {
			t.Fatalf("foreground refresh inherited background context.Canceled: %v", fgErr)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected geoFiles coalescing to share download, hits=%d", hits.Load())
		}
	})
}

func TestRefreshKeepsSelectedLegacyJSONTransport(t *testing.T) {
	m, _ := subscriptionManager(t)
	const profile = `{"remarks":"Node","outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"192.0.2.1","port":443,"password":"dummy"}]},"streamSettings":{"network":"ws","wsSettings":{"path":"/selected"}}}]}`
	body := profile
	m.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return textResponse(r, body), nil
	})}
	nodes, _, err := m.RefreshNodes(t.Context())
	if err != nil || len(nodes) != 1 {
		t.Fatal("initial load", err)
	}
	// In the old cache, the selected ID did not encode the WS path.
	m.mu.Lock()
	legacy := *nodes[0]
	legacy.ID = "legacy-id"
	m.nodes[0] = &legacy
	err = m.saveNodesCacheLocked()
	m.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.SelectNode(t.Context(), legacy.ID); err != nil {
		t.Fatal(err)
	}
	m2, _ := selectionManager(t, m.DataDir())
	m2.httpClient = m.httpClient
	body = "[" + strings.Replace(profile, "/selected", "/other", 1) + "," + profile + "]"
	got, _, err := m2.RefreshNodes(t.Context())
	if err != nil || len(got) != 2 {
		t.Fatal("missing transport variant", err)
	}
	selected := diskSettings(t, m2)
	if selected.ActiveNodeID != got[1].ID || selected.ActiveNodeSourceID != legacy.SourceID || got[1].Transport.Path != "/selected" {
		t.Fatal("lost selected transport after upgrading legacy cache")
	}
}
