package runner

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
)

type recoveryBackend struct {
	testTunnel
	mu     sync.Mutex
	online atomic.Bool
	down   atomic.Int64
	change chan<- struct{}
}

func (b *recoveryBackend) WatchNetwork(c chan<- struct{}) (func() bool, func()) {
	b.mu.Lock()
	b.change = c
	b.mu.Unlock()
	return b.online.Load, func() {
		b.mu.Lock()
		if b.change == c {
			b.change = nil
		}
		b.mu.Unlock()
	}
}
func (b *recoveryBackend) Traffic() (int64, int64, int) { return 0, b.down.Load(), 0 }

func setupRecovery(t *testing.T) (*Manager, *recoveryBackend) {
	t.Helper()
	b := &recoveryBackend{}
	b.online.Store(true)
	m, err := NewManager(t.TempDir(), engine.NewOrchestrator(b, nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	cfg := m.GetConfig()
	cfg.AutoCheckUpdates = false
	cfg.ManualNodeURIs = []string{nodeA, nodeB}
	cfg.AutoRecover = true
	if err = m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	return m, b
}

func TestRecoveryLifecycle(t *testing.T) {
	for _, test := range []string{"stop", "disable", "close", "switch", "offline", "traffic", "auth", "timeout", "rollback", "backoff"} {
		t.Run(test, func(t *testing.T) {
			m, b := setupRecovery(t)
			synctest.Test(t, func(t *testing.T) {
				defer m.Close()
				if _, err := m.Start(t.Context()); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				fail := func(msg string) {
					for range 3 {
						m.orch.Logs().Ingest("ERROR", "sing-box", "connection: open connection to example.test:443 using outbound/vless[proxy]: "+msg)
					}
					synctest.Wait()
				}
				if test == "auth" {
					fail("authentication failed: i/o timeout")
				} else {
					fail("dial tcp: i/o timeout")
				}
				var err error
				want := 1
				switch test {
				case "stop":
					_, err = m.Stop()
				case "close":
					m.Close()
				case "disable":
					val := false
					err = m.saveConfig(t.Context(), UserConfig{}, nil, &settingsPatch{AutoRecover: &val})
					if diskSettings(t, m).AutoRecover {
						t.Fatal("disabled preference lost")
					}
				case "offline":
					b.online.Store(false)
					b.change <- struct{}{}
				case "traffic":
					b.down.Add(1)
				case "switch":
					_, err = m.SelectNode(t.Context(), m.Nodes()[1].ID)
					want = 2
				case "timeout":
					want = 2
				case "rollback":
					m.opMu.Lock()
					b.failStarts = 1
					m.opMu.Unlock()
					want = 3
				case "backoff":
					for i, d := range recoveryDelays {
						time.Sleep(d - time.Millisecond)
						synctest.Wait()
						m.opMu.Lock()
						starts := b.starts
						m.opMu.Unlock()
						if starts != i+1 {
							t.Fatal("retry fired early", i, starts)
						}
						time.Sleep(time.Millisecond)
						synctest.Wait()
						fail("dial tcp: i/o timeout")
					}
					want = 1 + len(recoveryDelays)
				}
				if err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				if b.starts != want {
					t.Fatalf("starts=%d want %d", b.starts, want)
				}
				if test == "switch" && m.applied().ActiveNodeName != "Beta" {
					t.Fatal("lost manual switch")
				}
				if test == "stop" && m.applied().State != engine.StateDisconnected {
					t.Fatal("resumed after stop")
				}
			})
		})
	}
}

func TestRecoveryPhysicalDNS(t *testing.T) {
	m, b := setupRecovery(t)
	dns := "192.0.2.52"
	m.androidMode = true
	m.androidHooks = &AndroidHooks{GetSystemDNS: func() string { return dns }}
	synctest.Test(t, func(t *testing.T) {
		defer m.Close()
		if _, err := m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		wait := func() { synctest.Wait(); time.Sleep(3 * time.Second); synctest.Wait() }
		wait()
		b.change <- struct{}{}
		wait()
		dns = "172.19.0.2"
		b.change <- struct{}{}
		wait()
		b.online.Store(false)
		dns = "192.0.2.53"
		b.change <- struct{}{}
		wait()
		if b.starts != 1 {
			t.Fatal("unnecessary restart")
		}
		b.online.Store(true)
		b.change <- struct{}{}
		wait()
		if b.starts != 2 || m.appliedInput.SystemDNSServer != dns || m.applied().ActiveNodeName != "Alpha" {
			t.Fatal("handoff did not update DNS")
		}
	})
}

func TestRecoveryMigration(t *testing.T) {
	for _, raw := range []string{"", "{}", `{"auto_recover":false}`} {
		dir := t.TempDir()
		if raw != "" {
			if err := os.WriteFile(filepath.Join(dir, "user_config.json"), []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
		}
		m, _ := selectionManager(t, dir)
		if m.GetConfig().AutoRecover != (raw == "" || raw == "{}") {
			t.Fatal("incorrect default or lost preference")
		}
		disabled := false
		if err := m.saveConfig(t.Context(), UserConfig{}, nil, &settingsPatch{AutoRecover: &disabled}); err != nil {
			t.Fatal(err)
		}
		m.Close()
		restarted, _ := selectionManager(t, dir)
		if restarted.GetConfig().AutoRecover {
			t.Fatal("explicit opt-out lost on restart")
		}
	}
}

func TestRecoveryKeepsLiveNodeAfterSubscriptionRotation(t *testing.T) {
	m, b := setupRecovery(t)
	cfg := m.GetConfig()
	cfg.SubscriptionURLs = []string{"https://example.test/servers"}
	cfg.ManualNodeURIs = nil
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	m.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		uri := nodeA
		if requests.Add(1) > 1 {
			uri = strings.Replace(nodeA, "192.0.2.1", "192.0.2.4", 1)
		}
		return textResponse(r, uri), nil
	})}
	synctest.Test(t, func(t *testing.T) {
		defer m.Close()
		first, err := m.Start(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = m.RefreshNodes(t.Context()); err != nil {
			t.Fatal(err)
		}
		next := diskSettings(t, m).desired()
		if next.nodeID == first.ActiveNodeID {
			t.Fatal("subscription did not rotate")
		}
		for range 3 {
			m.orch.Logs().Ingest("ERROR", "sing-box", "connection: open connection to example.test:443 using outbound/vless[proxy]: dial tcp: i/o timeout")
		}
		synctest.Wait()
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if b.starts != 2 || m.applied().ActiveNodeID != first.ActiveNodeID || diskSettings(t, m).desired() != next || m.GetConfig().desired() != next || requests.Load() != 2 {
			t.Fatal("recovery changed live or future server")
		}
	})
}

func TestRecoveryFailuresAcrossInitialTimer(t *testing.T) {
	m, b := setupRecovery(t)
	synctest.Test(t, func(t *testing.T) {
		defer m.Close()
		if _, err := m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		for _, delay := range []time.Duration{time.Second, 2 * time.Second, time.Second} {
			time.Sleep(delay)
			synctest.Wait()
			m.orch.Logs().Ingest("ERROR", "sing-box", "connection: open connection to example.test:443 using outbound/vless[proxy]: dial tcp: i/o timeout")
			synctest.Wait()
		}
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if b.starts != 2 {
			t.Errorf("starts=%d after 3 failures at t=1,3,4s, want 2", b.starts)
		}
	})
}

func TestRecoveryDNSDuringFailedSwitch(t *testing.T) {
	testRecoveryDuringFailedSwitch(t, true)
}

func TestRecoveryTrafficResumesDuringFailedSwitch(t *testing.T) {
	testRecoveryDuringFailedSwitch(t, false)
}

func testRecoveryDuringFailedSwitch(t *testing.T, changeDNS bool) {
	t.Helper()
	m, b := setupRecovery(t)
	cfg := m.GetConfig()
	cfg.RoutingMode = "proxy"
	cfg.Configs = []ConfigProfile{{ID: "one", Name: "First", RawCache: slowRules}}
	cfg.ActiveConfigID = "one"
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	m.androidMode = true
	dns := "192.0.2.52"
	m.androidHooks = &AndroidHooks{GetSystemDNS: func() string { return dns }}
	synctest.Test(t, func(t *testing.T) {
		defer m.Close()
		if _, err := m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		time.Sleep(3 * time.Second)
		synctest.Wait()
		release := make(chan struct{})
		m.cache.DirectClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			<-release
			return textResponse(r, "<html>not a rule set</html>"), nil
		})}
		done := make(chan error, 1)
		go func() { _, err := m.SetRoutingMode(t.Context(), "config"); done <- err }()
		synctest.Wait()
		if m.pending == nil || !m.pending.preparing {
			t.Fatal("setup: no pending operation")
		}
		if changeDNS {
			dns = "192.0.2.53"
			b.change <- struct{}{}
		} else {
			for range 3 {
				m.orch.Logs().Ingest("ERROR", "sing-box", "connection: open connection to example.test:443 using outbound/vless[proxy]: dial tcp: i/o timeout")
			}
		}
		synctest.Wait()
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if !changeDNS {
			b.down.Add(1)
		}
		close(release)
		if err := <-done; err == nil {
			t.Fatal("switch was supposed to fail")
		}
		synctest.Wait()
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		if m.appliedInput.SystemDNSServer != dns {
			t.Errorf("failed switch dropped DNS signal: mode=%s DNS=%s", m.applied().RoutingMode, m.appliedInput.SystemDNSServer)
		}
		if !changeDNS && b.starts != 1 {
			t.Errorf("unexpected restart after traffic resumed: starts=%d", b.starts)
		}
	})
}

func TestRecoveryDNSAfterCooldown(t *testing.T) {
	m, b := setupRecovery(t)
	m.androidMode = true
	dns := "192.0.2.52"
	m.androidHooks = &AndroidHooks{GetSystemDNS: func() string { return dns }}
	synctest.Test(t, func(t *testing.T) {
		defer m.Close()
		if _, err := m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		for _, d := range recoveryDelays {
			for range 3 {
				m.orch.Logs().Ingest("ERROR", "sing-box", "connection: open connection to example.test:443 using outbound/vless[proxy]: dial tcp: i/o timeout")
			}
			synctest.Wait()
			time.Sleep(d)
			synctest.Wait()
		}
		if b.starts != 1+len(recoveryDelays) {
			t.Fatalf("setup: starts=%d", b.starts)
		}
		dns = "192.0.2.53"
		b.change <- struct{}{}
		synctest.Wait()
		time.Sleep(time.Minute)
		synctest.Wait()
		m.opMu.Lock()
		starts := b.starts
		m.opMu.Unlock()
		if starts != 1+len(recoveryDelays) {
			t.Fatal("cooldown ignored")
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if m.appliedInput.SystemDNSServer != dns {
			t.Errorf("still using old DNS after 3 quiet minutes: %s", m.appliedInput.SystemDNSServer)
		}
	})
}
