package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
)

const (
	nodeA = "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?security=tls&type=tcp#Alpha"
	nodeB = "vless://00000000-0000-4000-8000-000000000002@192.0.2.2:443?security=tls&type=tcp#Beta"
)

type testTunnel struct {
	failStarts    int
	starts, stops int
	plan          string
}

func (*testTunnel) SetLogBus(*engine.LogBus)                {}
func (*testTunnel) StartXray(context.Context, []byte) error { return nil }
func (*testTunnel) StopXray() error                         { return nil }
func (b *testTunnel) StartSingBox(_ context.Context, data []byte) error {
	b.starts++
	if b.failStarts > 0 {
		b.failStarts--
		return errors.New("test backend unavailable")
	}
	b.plan = string(data)
	return nil
}
func (b *testTunnel) StopSingBox() error {
	b.stops++
	b.plan = ""
	return nil
}

func selectionManager(t *testing.T, dir string) (*Manager, *testTunnel) {
	t.Helper()
	b := &testTunnel{}
	m, err := NewManager(dir, engine.NewOrchestrator(b, nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m, b
}

func setupSelection(t *testing.T) (*Manager, *testTunnel) {
	t.Helper()
	m, b := selectionManager(t, t.TempDir())
	cfg := m.GetConfig()
	cfg.AutoCheckUpdates = false
	cfg.ManualNodeURIs = []string{nodeA, nodeB}
	cfg.Configs = []ConfigProfile{
		{ID: "one", Name: "First", RawCache: "[Rule]\nFINAL,PROXY\n"},
		{ID: "two", Name: "Second", RawCache: "[Rule]\nFINAL,DIRECT\n"},
	}
	cfg.RoutingMode, cfg.ActiveConfigID = "config", "one"
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	return m, b
}

func diskSettings(t *testing.T, m *Manager) UserConfig {
	t.Helper()
	data, err := os.ReadFile(m.configFilePath())
	if err != nil {
		t.Fatal(err)
	}
	var cfg UserConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestProfileDestinationPortOverride(t *testing.T) {
	m, _ := setupSelection(t)
	profile := m.GetConfig().Configs[0]
	profile.RawCache = "[Rule]\nDST-PORT,3724,DIRECT\nFINAL,PROXY\n"
	profile.CustomRules = []CustomRuleEntry{{Enabled: true, Type: "DST-PORT", Value: "65536", Policy: "REJECT"}}
	if _, err := m.UpdateConfigProfile(t.Context(), profile); err == nil {
		t.Fatal("invalid destination port was accepted")
	}
	if len(diskSettings(t, m).Configs[0].CustomRules) != 0 {
		t.Fatal("invalid override was persisted")
	}
	profile.CustomRules[0].Value = "3724"
	if _, err := m.UpdateConfigProfile(t.Context(), profile); err != nil {
		t.Fatal(err)
	}
	cfg:=m.GetConfig()
    job,err:=m.beginBuild(&cfg,accessFor(t.Context(),cfg))
    if err!=nil{t.Fatal(err)}
    defer job.close()
    input,err:=job.prepare(activeProfile(&cfg),m.Nodes()[0])
    warnings:=job.warnings
	if err != nil || len(warnings) != 0 {
		t.Fatalf("profile load: %v, %v", err, warnings)
	}
	rules := input.Merged.Rules
	if len(rules) != 2 || rules[0].Value != "3724" || rules[0].Policy != "REJECT" || rules[1].Policy != "DIRECT" {
		t.Fatalf("unexpected override priority: %+v", rules)
	}
}

func TestSwitchRestoresAppliedSelection(t *testing.T) {
	for _, kind := range []string{"node", "mode", "profile", "compile", "save"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			m, b := setupSelection(t)
			closed := 0
			m.SetAndroidHooks(&AndroidHooks{AfterStop: func() { closed++ }})
			initial, err := m.Start(ctx)
			if err != nil {
				t.Fatal(err)
			}
			plan := b.plan
			var pushed engine.StatusSnapshot
			m.SetStatusCallback(func(st engine.StatusSnapshot, cfg UserConfig) {
				pushed = st
				if ActiveRouteLabel(st, cfg) != "First" {
					t.Error("incorrect notification route")
				}
			})
			if kind == "compile" {
				cfg := m.GetConfig()
				cfg.SplitTunnelMode = "include"
				if err := m.SaveConfig(cfg); err != nil {
					t.Fatal(err)
				}
			} else if kind == "save" {
				if err := os.Mkdir(m.configFilePath()+".tmp", 0700); err != nil {
					t.Fatal(err)
				}
			} else {
				b.failStarts = 1
			}
			var st engine.StatusSnapshot
			switch kind {
			case "profile":
				st, err = m.SelectConfigProfile(ctx, "two")
			case "mode", "compile":
				st, err = m.SetRoutingMode(ctx, "direct")
			default:
				st, err = m.SelectNode(ctx, m.Nodes()[1].ID)
			}
			if err == nil || st.State != engine.StateConnected || st.ActiveNodeID != initial.ActiveNodeID ||
				st.RoutingMode != "config" || st.ActiveConfigID != "one" || st.ActiveConfName != "First" ||
				pushed.ActiveNodeID != initial.ActiveNodeID || b.plan == "" || b.plan != plan || closed != 0 {
				t.Fatalf("failed switch: state=%+v callback=%+v afterStop=%d err=%v", st, pushed, closed, err)
			}
			if kind == "compile" {
				if b.stops != 0 || b.starts != 1 {
					t.Error("compilation failure interrupted VPN")
				}
			} else if b.starts != 3 || !strings.Contains(err.Error(), "восстановлено") {
				t.Fatalf("missing rollback: %v (starts=%d)", err, b.starts)
			}
			for _, cfg := range []UserConfig{m.GetConfig(), diskSettings(t, m)} {
				if cfg.ActiveNodeID != initial.ActiveNodeID || cfg.ActiveNodeName != "Alpha" || cfg.ActiveNodeSourceID != manualSourceID || cfg.RoutingMode != "config" || cfg.ActiveConfigID != "one" {
					t.Error("failed selection committed")
				}
			}
		})
	}
}

func TestRollbackFailureReportsDisconnected(t *testing.T) {
	m, b := setupSelection(t)
	closed := 0
	m.SetAndroidHooks(&AndroidHooks{AfterStop: func() { closed++ }})
	if _, err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.failStarts = 2
	st, err := m.SelectNode(t.Context(), m.Nodes()[1].ID)
	if err == nil || st.State != engine.StateError || !strings.Contains(st.LastError, "восстановить") ||
		st.ActiveNodeID != "" || st.RoutingMode != "" || b.plan != "" || closed != 1 || diskSettings(t, m).ActiveNodeName != "Alpha" {
		t.Fatalf("bad failed rollback: %+v %v afterStop=%d", st, err, closed)
	}
}

func TestSelectionLifecycle(t *testing.T) {
	m, b := setupSelection(t)
	ctx := t.Context()
	if st, err := m.SelectNode(ctx, m.Nodes()[1].ID); err != nil || st.State != engine.StateDisconnected || b.starts != 0 {
		t.Fatalf("offline selection: %v %v", st, err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if st, err := m.Start(ctx); err != nil || st.ActiveNodeName != "Beta" {
				t.Errorf("start: %+v %v", st, err)
			}
		})
	}
	wg.Wait()
	if b.starts != 1 {
		t.Fatalf("duplicate starts: %d", b.starts)
	}
	if err := m.DeleteConfigProfile("one"); err == nil {
		t.Fatal("deleted live profile")
	}
	st, err := m.SelectConfigProfile(ctx, "two")
	if err != nil || st.ActiveConfigID != "two" || ActiveRouteLabel(st, UserConfig{RoutingMode: "proxy"}) != "Second" {
		t.Fatalf("%v %v", st, err)
	}
	st, err = m.SelectNode(ctx, m.Nodes()[0].ID)
	if err != nil || st.ActiveNodeName != "Alpha" {
		t.Fatalf("%v %v", st, err)
	}
	st, err = m.SetRoutingMode(ctx, "direct")
	if err != nil || st.RoutingMode != "direct" || ActiveRouteLabel(st, UserConfig{RoutingMode: "config"}) != "DIRECT" {
		t.Fatalf("%v %v", st, err)
	}
	if _, err = m.SelectConfigProfile(ctx, "one"); err != nil || b.starts != 4 {
		t.Fatalf("extraneous reload %v %d", err, b.starts)
	}
	if _, err = m.SetRoutingMode(ctx, "config"); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err = m.RefreshConfAndResources(ctx); err != nil || b.plan != "" {
		t.Fatal("scheduled reload undid stop")
	}
	cfg := diskSettings(t, m)
	if cfg.ActiveConfigID != "one" || cfg.RoutingMode != "config" || cfg.ActiveNodeName != "Alpha" {
		t.Fatal("wrong persisted selection")
	}
}

func TestActiveDeletionRequiresConfirmationHTTP(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	m, _ := setupSelection(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- ServeOnListenerWithOptions(ctx, m, ln, ServeOptions{AuthToken: "test"}) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	post := func(path string, body any, confirm string, want int) map[string]any {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, "POST", "http://"+ln.Addr().String()+"/api/"+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Neeo-Token", "test")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Neeo-Confirm-Disconnect", confirm)
		res, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want {
			t.Fatalf("%s: %d %v %s", path, res.StatusCode, err, data)
		}
		var result map[string]any
		if err = json.Unmarshal(data, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	stale := m.GetConfig()
	post("start", nil, "", 200)
	a, beta := m.Nodes()[0].ID, m.Nodes()[1].ID
	post("nodes/select", map[string]string{"id": beta}, "", 200)
	post("nodes/select", map[string]string{"id": "missing"}, "", 400)
	stale.ManualNodeURIs = nil
	post("config", stale, "", 200)
	if len(m.Nodes()) != 2 || m.GetConfig().ActiveNodeID != beta {
		t.Fatal("unrelated settings save overwrote active selection")
	}
	stale.ManualNodeURIs = []string{nodeA}
	ask := post("config", stale, "", 409)
	if ask["confirm_node_id"] != beta {
		t.Fatal("wrong node requested")
	}
	post("config", stale, a, 409)
	st, _, _ := m.Status()
	if len(m.Nodes()) != 2 || st.State != engine.StateConnected || diskSettings(t, m).ActiveNodeID != beta {
		t.Fatal("unconfirmed deletion took effect")
	}
	post("config", stale, beta, 200)
	st, _, _ = m.Status()
	if st.State != engine.StateDisconnected || len(m.Nodes()) != 1 || !diskSettings(t, m).NodeSelectionRequired {
		t.Fatal("confirmed deletion not applied")
	}
	restarted, rb := selectionManager(t, m.DataDir())
	if started, err := restarted.AutoConnectIfEnabled(ctx); started || err != nil {
		t.Fatal("selected another server on launch")
	}
	if _, err := restarted.Start(ctx); err == nil || rb.starts != 0 {
		t.Fatal("selected another server from notification")
	}
	if _, err := restarted.SelectNode(ctx, a); err != nil {
		t.Fatal(err)
	}
	if started, err := restarted.AutoConnectIfEnabled(ctx); !started || err != nil || rb.starts != 1 {
		t.Fatal("explicit selection did not restore auto-connect")
	}
}
