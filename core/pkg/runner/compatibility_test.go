package runner

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os/exec"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
)

// Exercise the actual document returned by both hosts, including the bootstrap.
// Node is only used by this development check, never by the client or its build.
func TestWebDocumentContract(t *testing.T) {
	for _, tc := range []struct{ android, tv bool }{{false, false}, {true, false}, {true, true}} {
		w := httptest.NewRecorder()
		uiPage(tc.android, tc.tv).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		page := w.Body.String()
		t.Logf("android=%v tv=%v bytes=%d sha256=%x", tc.android, tc.tv, len(page), sha256.Sum256([]byte(page)))
		if w.Code != 200 || strings.Count(page, "<script>") != 1 || strings.Count(page, "<style>") != 1 ||
			strings.Count(page, ">v"+AppVersion+"<") != 3 || strings.Count(page, presetCountryMMDBURL) != 2 || strings.Count(page, presetASNMMDBURL) != 2 {
			t.Fatal("incomplete embedded document")
		}
		if strings.Contains(page, "<html data-android data-tv ") != (tc.android && tc.tv) ||
			strings.Contains(page, `content="width=1080"`) != (tc.android && tc.tv) {
			t.Fatalf("unexpected TV document markup for android=%v tv=%v", tc.android, tc.tv)
		}
	}
	mgr, _ := setupSelection(t)
	mux := uiMux(mgr, false)
	for _, path := range regexp.MustCompile(`/api/[a-z0-9/-]+`).FindAllString(desktopAppHTML, -1) {
		if _, pattern := mux.Handler(httptest.NewRequest("GET", path, nil)); pattern != path {
			t.Errorf("no registered handler for %s", path)
		}
	}
	t.Run("JavaScript", func(t *testing.T) {
		node, err := exec.LookPath("node")
		if err != nil {
			t.Skip("Node.js unavailable")
		}
		cmd := exec.Command(node, "testdata/web_contract.cjs")
		cmd.Stdin = strings.NewReader(desktopAppHTML)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("WebUI: %s (%v)", out, err)
		} else {
			t.Log(string(out))
		}
	})
}

func TestSettingsRoundTripAcrossRestart(t *testing.T) {
	m, _ := setupSelection(t)
	cfg := m.GetConfig()
	cfg.AutoConnect = false
	cfg.MinimizeToTray = false
	cfg.AllowInsecureTLS = true
	cfg.ConfRefreshHours, cfg.SubRefreshHours, cfg.GeoRefreshHours, cfg.LogRetentionDays = 0, 0, 0, 0
	cfg.Theme = "dark"
	cfg.Language = "en"
	cfg.CollapsedGroups = []string{"source:sub-1"}
	cfg.SplitTunnelMode = "exclude"
	cfg.SplitTunnelProcesses = []string{"example.exe"}
	cfg.Configs[0].CustomRules = []CustomRuleEntry{{ID: "rule", Enabled: true, Type: "DST-PORT", Value: "3724", Policy: "DIRECT"}}
	cfg.Modules = []ModuleEntry{{ID: "m", Name: "Test", Content: "[Rule]\nDOMAIN,example.test,REJECT"}}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SelectNode(t.Context(), m.Nodes()[1].ID); err != nil {
		t.Fatal(err)
	}
	before := diskSettings(t, m)
	m.Close()
	restarted, _ := selectionManager(t, m.DataDir())
	if !reflect.DeepEqual(before, restarted.GetConfig()) || !reflect.DeepEqual(m.Nodes(), restarted.Nodes()) {
		t.Fatal("settings or selection changed after restart")
	}
	if started, err := restarted.AutoConnectIfEnabled(t.Context()); err != nil || started {
		t.Fatal("auto_connect=false ignored")
	}
}

// No real tunnel or outbound traffic: use production parsers, compiler and
// schema validation with a recording backend at the OS boundary.
func TestConnectionProtocolMatrix(t *testing.T) {
	const uuid = "00000000-0000-4000-8000-000000000001"
	const host = "@192.0.2.1:443"
	profiles := map[string]string{
		"vless":     nodeA,
		"reality":   "vless://" + uuid + host + "?security=reality&type=tcp&fp=firefox&pbk=uR0Y9XXnLCHMDvBV99JPvY1l-ftxzjZ8iRLc04SKyw4&sni=example.test",
		"xhttp":     "vless://" + uuid + host + "?security=tls&type=xhttp&path=%2Fa&sni=example.test",
		"ech":       "vless://" + uuid + host + "?security=tls&type=xhttp&ech=QUdEK0RRQmNBQUFn&sni=example.test",
		"hysteria2": "hysteria2://dummy" + host,
		"tuic":      "tuic://" + uuid + ":dummy" + host,
		"naive":     "naive+https://test:dummy" + host,
		"trojan":    "trojan://dummy" + host,
		"ss":        "ss://aes-128-gcm:dummy" + host,
		"vmess":     "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"add":"192.0.2.1","port":443,"id":"`+uuid+`","net":"tcp"}`)),
	}
	for name, uri := range profiles {
		t.Run(name, func(t *testing.T) {
			m, b := setupSelection(t)
			cfg := m.GetConfig()
			cfg.ManualNodeURIs = []string{uri, nodeB}
			if err := m.SaveConfig(cfg); err != nil {
				t.Fatal(err)
			}
			nodes := m.Nodes()
			if len(nodes) != 2 {
				t.Fatal("profile missing")
			}
			ctx := t.Context()
			for _, mode := range []string{"config", "proxy", "direct"} {
				if _, err := m.SetRoutingMode(ctx, mode); err != nil {
					t.Fatal(err)
				}
				st, err := m.Start(ctx)
				if err != nil || st.ActiveNodeID != nodes[0].ID || st.RoutingMode != mode {
					t.Fatalf("start %s: %v", mode, err)
				}
				var plan map[string]any
				if err := json.Unmarshal([]byte(b.plan), &plan); err != nil {
					t.Fatal(err)
				}
				if err := engine.ValidateOptions(plan); err != nil {
					t.Fatal(err)
				}
				original := b.plan
				b.failStarts = 1
				restored, err := m.SelectNode(ctx, nodes[1].ID)
				if err == nil || restored.State != engine.StateConnected || restored.ActiveNodeID != st.ActiveNodeID || b.plan != original || diskSettings(t, m).ActiveNodeID != st.ActiveNodeID {
					t.Fatal("rollback failed in " + mode)
				}
				if _, err = m.SelectNode(ctx, nodes[1].ID); err != nil {
					t.Fatal(err)
				}
				if _, err = m.SelectNode(ctx, nodes[0].ID); err != nil {
					t.Fatal(err)
				}
				if _, err = m.Stop(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
