package runner

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
)

const slowRules = "[Rule]\nRULE-SET,https://example.test/slow,DIRECT\nFINAL,PROXY\n"

func TestCurrentSelectionSupersedesSlowSwitch(t *testing.T) {
	for _, change := range []string{"same-mode", "rollback", "stop-restart"} {
		t.Run(change, func(t *testing.T) {
			m, b := setupSelection(t)
			ctx := t.Context()
			cfg := m.GetConfig()
			cfg.RoutingMode = "proxy"
			cfg.Configs[0].RawCache = slowRules
			if err := m.SaveConfig(cfg); err != nil {
				t.Fatal(err)
			}
			initial, err := m.Start(ctx)
			if err != nil {
				t.Fatal(err)
			}
			want := m.GetConfig().desired()
			started, release := make(chan struct{}), make(chan struct{})
			m.cache.DirectClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				close(started)
				<-release
				return textResponse(r, "DOMAIN,example.test\n"), nil
			})}
			err = delayedResponse(t, func() error { _, err := m.SetRoutingMode(ctx, "config"); return err }, func() {
				m.opMu.Lock()
				pending := m.pending != nil && m.pending.target.mode == "config"
				m.opMu.Unlock()
				st, _, _ := m.Status()
				if !pending || st.RoutingMode != "proxy" || diskSettings(t, m).desired() != want {
					t.Error("candidate leaked before activation")
				}
				switch change {
				case "same-mode":
					if _, err := m.SetRoutingMode(ctx, "proxy"); err != nil {
						t.Error(err)
					}
				case "rollback":
					b.failStarts = 1
					if _, err := m.SelectNode(ctx, m.Nodes()[1].ID); err == nil {
						t.Error("expected backend failure")
					}
				case "stop-restart":
					if _, err := m.Stop(); err != nil {
						t.Error(err)
					}
					if _, err := m.Start(ctx); err != nil {
						t.Error(err)
					}
				}
			}, started, release)
			st, _, _ := m.Status()
			if !errors.Is(err, context.Canceled) || m.pending != nil || st.State != engine.StateConnected || st.RoutingMode != "proxy" || st.ActiveNodeID != initial.ActiveNodeID || diskSettings(t, m).desired() != want || m.GetConfig().desired() != want {
				t.Fatalf("superseded switch changed the current connection: %v", err)
			}
		})
	}
}

func TestOverlappingProfileSwitches(t *testing.T) {
	m, b := setupSelection(t)
	cfg := m.GetConfig()
	cfg.Configs[1].RawCache = slowRules
	cfg.Configs = append(cfg.Configs, ConfigProfile{ID: "three", Name: "Third", RawCache: "[Rule]\nRULE-SET,https://example.test/last,DIRECT\nFINAL,PROXY\n"})
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		slow, last := make(chan struct{}), make(chan struct{})
		m.cache.DirectClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/slow" {
				<-slow
			} else {
				<-last
			}
			return textResponse(r, "DOMAIN,example.test\n"), nil
		})}
		switchTo := func(id string) <-chan error {
			done := make(chan error, 1)
			go func() { _, err := m.SelectConfigProfile(t.Context(), id); done <- err }()
			synctest.Wait()
			return done
		}
		first := switchTo("two")
		second := switchTo("three")
		close(slow)
		err := <-first
		if !errors.Is(err, context.Canceled) || m.pending == nil || m.pending.target.profileID != "three" || b.starts != 1 || m.applied().ActiveConfigID != "one" || diskSettings(t, m).ActiveConfigID != "one" {
			t.Error("an older result replaced the pending selection")
		}
		close(last)
		if err := <-second; err != nil || m.pending != nil || m.applied().ActiveConfigID != "three" || diskSettings(t, m).ActiveConfigID != "three" || b.starts != 2 {
			t.Errorf("newest profile did not commit: %v", err)
		}
	})
}

func TestManualStartPriority(t *testing.T) {
	for _, stop := range []bool{false, true} {
		name := "connected"
		if stop {
			name = "stopped"
		}
		t.Run(name, func(t *testing.T) {
			m, b := setupSelection(t)
			cfg := m.GetConfig()
			cfg.Configs[0].RawCache = slowRules
			if err := m.SaveConfig(cfg); err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				var calls atomic.Int32
				m.cache.DirectClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					calls.Add(1)
					<-release
					return textResponse(r, "DOMAIN,example.test\n"), nil
				})}
				done := make(chan error, 2)
				for range 2 {
					go func() { _, err := m.Start(t.Context()); done <- err }()
					synctest.Wait()
				}
				if m.pending == nil || calls.Load() != 1 {
					t.Error("duplicate start did not wait")
				}
				if started, err := m.AutoConnectIfEnabled(t.Context()); started || err != nil {
					t.Error("auto-connect interrupted a manual operation")
				}
				before := m.GetConfig()
				candidate := cloneConfig(before)
				candidate.Configs[0].Result = "background"
				published := make(chan error, 1)
				go func() {
					build := routeBuild{m: m, background: true}
					_, err := build.publish(t.Context(), before, candidate, &candidate.Configs[0], compiler.CompileInput{}, false)
					published <- err
				}()
				synctest.Wait()
				if len(published) != 0 {
					t.Error("background refresh published before manual operation")
				}
				if stop {
					if _, err := m.Stop(); err != nil {
						t.Error(err)
					}
				}
				close(release)
				for range 2 {
					err := <-done
					if (stop && !errors.Is(err, context.Canceled)) || (!stop && err != nil) {
						t.Errorf("unexpected start result: %v", err)
					}
				}
				err := <-published
				if stop {
					if err != nil || b.starts != 0 || m.applied().State != engine.StateDisconnected {
						t.Errorf("unexpected restart after stop: %v", err)
					}
				} else if !errors.Is(err, context.Canceled) || b.starts != 1 || m.applied().State != engine.StateConnected || m.GetConfig().Configs[0].Result == "background" {
					t.Errorf("obsolete background result was accepted: %v", err)
				}
				if m.pending != nil {
					t.Error("pending operation left behind")
				}
			})
		})
	}
}

func TestStartJoinsBackgroundNodeDiscovery(t *testing.T) {
	m, b := selectionManager(t, t.TempDir())
	cfg := m.GetConfig()
	cfg.AutoCheckUpdates = false
	cfg.SubscriptionURLs = []string{"https://example.test/servers"}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var calls atomic.Int32
		m.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			<-release
			return textResponse(r, nodeA), nil
		})}
		done := make(chan error, 2)
		go func() { _, _, err := m.refreshSubscription(t.Context(), "", true); done <- err }()
		synctest.Wait()
		go func() { _, err := m.Start(t.Context()); done <- err }()
		synctest.Wait()
		close(release)
		for range 2 {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
		if calls.Load() != 1 || b.starts != 1 || m.pending != nil || m.applied().ActiveNodeName != "Alpha" {
			t.Error("initial discovery was duplicated or blocked")
		}
	})
}

func TestManualStartSupersedesAutoConnect(t *testing.T) {
	m, b := setupSelection(t)
	cfg := m.GetConfig()
	cfg.Configs[0].RawCache = slowRules
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	m.cache.DirectClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return textResponse(r, "DOMAIN,example.test\n"), nil
	})}
	err := delayedResponse(t, func() error { _, err := m.AutoConnectIfEnabled(t.Context()); return err }, func() {
		if _, err := m.Start(t.Context()); err != nil {
			t.Error(err)
		}
	}, started, release)
	if !errors.Is(err, context.Canceled) || m.pending != nil || b.starts != 1 || m.applied().State != engine.StateConnected {
		t.Errorf("late automatic start changed connection: %v", err)
	}
}

func TestRoutingKeepsLiveServerAfterRotation(t *testing.T) {
	for _, action := range []string{"mode", "edit", "profile"} {
		t.Run(action, func(t *testing.T) {
			m, _ := setupSelection(t)
			cfg := m.GetConfig()
			cfg.SubscriptionURLs = []string{"https://example.test/servers"}
			cfg.ManualNodeURIs = nil
			if err := m.SaveConfig(cfg); err != nil {
				t.Fatal(err)
			}
			uri := nodeA
			m.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) { return textResponse(r, uri), nil })}
			first, err := m.Start(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			uri = strings.Replace(nodeA, "192.0.2.1", "192.0.2.4", 1)
			if _, _, err = m.RefreshNodes(t.Context()); err != nil {
				t.Fatal(err)
			}
			next := m.GetConfig().ActiveNodeID
			if next == first.ActiveNodeID || m.applied().ActiveNodeID != first.ActiveNodeID {
				t.Fatal("setup failed")
			}
			switch action {
			case "mode":
				_, err = m.SetRoutingMode(t.Context(), "proxy")
			case "profile":
				_, err = m.SelectConfigProfile(t.Context(), "two")
			case "edit":
				p := m.GetConfig().Configs[0]
				p.RawCache = "[Rule]\nDOMAIN,example.org,DIRECT\nFINAL,PROXY\n"
				_, err = m.UpdateConfigProfile(t.Context(), p)
			}
			if err != nil {
				t.Error(err)
			}
			if m.applied().ActiveNodeID != first.ActiveNodeID {
				t.Error("active server changed on " + action)
			}
			if m.GetConfig().ActiveNodeID != next || diskSettings(t, m).ActiveNodeID != next {
				t.Error("lost desired node")
			}
			if _, err = m.Stop(); err != nil {
				t.Fatal(err)
			}
			if st, err := m.Start(t.Context()); err != nil || st.ActiveNodeID != next {
				t.Fatalf("new connection did not use updated subscription: %v", err)
			}
		})
	}
}
