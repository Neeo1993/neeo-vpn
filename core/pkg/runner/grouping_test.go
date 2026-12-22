package runner

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRefreshNodes_SeparateSubscriptionGroupsAndLocalConnections(t *testing.T) {
	mgr, err := NewManager(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	mgr.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			hdr := make(http.Header)
			var body string
			switch r.URL.Path {
			case "/sub1":
				hdr.Set("Content-Disposition", "attachment; filename*=UTF-8''%D0%9F%D0%BE%D0%B4%D0%BF%D0%B8%D1%81%D0%BA%D0%B0%20%D0%90.txt")
				body = "vless://00000000-0000-4000-8000-000000000001@a.example.com:443?security=tls&type=tcp#NodeA\n"
			case "/sub2":
				body = "vless://00000000-0000-4000-8000-000000000002@b.example.com:443?security=tls&type=tcp#NodeB\n"
			case "/sub3":
				body = "vless://00000000-0000-4000-8000-000000000003@c.example.com:443?security=tls&type=tcp#NodeC\nnaive+https://u:p@n.example.com:443#SubNaive\n"
			default:
				return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("")), Header: hdr}, nil
			}
			return &http.Response{
				StatusCode: 200,
				Header:     hdr,
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		}),
	}

	cfg := mgr.GetConfig()
	cfg.SubscriptionURLs = []string{
		"https://panel.example.test/sub1",
		"https://panel.example.test/sub2",
		"https://panel.example.test/sub3",
	}
	cfg.ManualNodeURIs = []string{"naive+https://user:pass@local.example.com:443?sni=local.example.com#LocalNaive"}
	if err := mgr.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	nodes, warns, err := mgr.RefreshNodes(context.Background())
	if err != nil {
		t.Fatalf("RefreshNodes: %v (warnings: %v)", err, warns)
	}

	groupsByName := map[string]string{}
	for _, n := range nodes {
		groupsByName[n.Name] = n.Group
	}

	if groupsByName["NodeA"] != "Подписка А" {
		t.Fatalf("expected RFC 5987 decoded title 'Подписка А', got %q (all=%v)", groupsByName["NodeA"], groupsByName)
	}
	if groupsByName["NodeB"] != "panel.example.test #1" {
		t.Fatalf("expected disambiguated group 'panel.example.test #1', got %q", groupsByName["NodeB"])
	}
	if groupsByName["NodeC"] != "panel.example.test #2" {
		t.Fatalf("expected disambiguated group 'panel.example.test #2', got %q", groupsByName["NodeC"])
	}
	if groupsByName["SubNaive"] != LocalConnectionsGroup {
		t.Fatalf("expected Naive node from subscription in %q, got %q", LocalConnectionsGroup, groupsByName["SubNaive"])
	}
	if groupsByName["LocalNaive"] != LocalConnectionsGroup {
		t.Fatalf("expected manual Naive node in %q, got %q", LocalConnectionsGroup, groupsByName["LocalNaive"])
	}

	// Verify collapsed groups persistence round-trip.
	if err := mgr.SetCollapsedGroups([]string{"Подписка А", LocalConnectionsGroup, "Подписка А"}); err != nil {
		t.Fatalf("SetCollapsedGroups: %v", err)
	}
	gotCfg := mgr.GetConfig()
	if len(gotCfg.CollapsedGroups) != 2 || gotCfg.CollapsedGroups[0] != "Подписка А" || gotCfg.CollapsedGroups[1] != LocalConnectionsGroup {
		t.Fatalf("unexpected collapsed_groups: %#v", gotCfg.CollapsedGroups)
	}

	// Verify SaveConfig preserves collapsed_groups when omitted (nil).
	gotCfg.CollapsedGroups = nil
	if err := mgr.SaveConfig(gotCfg); err != nil {
		t.Fatalf("SaveConfig preserve: %v", err)
	}
	afterCfg := mgr.GetConfig()
	if len(afterCfg.CollapsedGroups) != 2 {
		t.Fatalf("expected SaveConfig to preserve collapsed_groups, got %#v", afterCfg.CollapsedGroups)
	}
}

func TestAutoConnectDefaultAndActiveNodePersistence(t *testing.T) {
	dir := t.TempDir()
	// Simulate an older user_config.json without the auto_connect key.
	legacyJSON := `{"active_node_id":"old-id","active_node_name":"NodeB","routing_mode":"proxy"}`
	if err := os.WriteFile(filepath.Join(dir, "user_config.json"), []byte(legacyJSON), 0o644); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}

	mgr, err := NewManager(dir, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	cfg := mgr.GetConfig()
	if !cfg.AutoConnect {
		t.Fatalf("expected legacy config migration to enable AutoConnect by default")
	}
	if cfg.ActiveNodeID != "old-id" || cfg.ActiveNodeName != "NodeB" {
		t.Fatalf("unexpected active node loaded: %q / %q", cfg.ActiveNodeID, cfg.ActiveNodeName)
	}

	// Saving config with empty ActiveNodeID must preserve previously chosen server.
	cfg.ActiveNodeID = ""
	cfg.ActiveNodeName = ""
	if err := mgr.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	preserved := mgr.GetConfig()
	if preserved.ActiveNodeID != "old-id" || preserved.ActiveNodeName != "NodeB" {
		t.Fatalf("expected ActiveNodeID/Name preserved, got %q / %q", preserved.ActiveNodeID, preserved.ActiveNodeName)
	}

	// AutoConnectIfEnabled with 0 nodes should be a safe no-op.
	started, err := mgr.AutoConnectIfEnabled(context.Background())
	if err != nil || started {
		t.Fatalf("expected no-op when no nodes loaded, got started=%v err=%v", started, err)
	}

	// Refreshing nodes should remap ActiveNodeID to the new node matching ActiveNodeName.
	mgr.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body := "vless://00000000-0000-4000-8000-000000000001@a.example.com:443?security=tls&type=tcp#NodeA\n" +
				"vless://00000000-0000-4000-8000-000000000002@b.example.com:443?security=tls&type=tcp#NodeB\n"
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
		}),
	}
	preserved.SubscriptionURLs = []string{"https://sub.example.test/list"}
	if err := mgr.SaveConfig(preserved); err != nil {
		t.Fatalf("SaveConfig sub: %v", err)
	}
	nodes, _, err := mgr.RefreshNodes(context.Background())
	if err != nil {
		t.Fatalf("RefreshNodes: %v", err)
	}
	var nodeBID string
	for _, n := range nodes {
		if n.Name == "NodeB" {
			nodeBID = n.ID
		}
	}
	remapped := mgr.GetConfig()
	if remapped.ActiveNodeID != nodeBID || remapped.ActiveNodeName != "NodeB" {
		t.Fatalf("expected ActiveNodeID remapped to %q, got %q (%q)", nodeBID, remapped.ActiveNodeID, remapped.ActiveNodeName)
	}
}

func TestRefreshDuplicateLabelsAfterRestart(t *testing.T) {
	m, _ := selectionManager(t, t.TempDir())
	cfg := m.GetConfig()
	cfg.AutoCheckUpdates = false
	cfg.SubscriptionURLs = []string{"https://example.test/first", "https://example.test/second"}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := nodeA
		if r.URL.Path == "/second" {
			body = nodeB
		}
		resp := textResponse(r, body)
		resp.Header.Set("Profile-Title", "Same")
		return resp, nil
	})}
	m.httpClient = client
	nodes, _, err := m.RefreshNodes(t.Context())
	if err != nil || len(nodes) != 2 {
		t.Fatal("initial load", err)
	}
	// Simulate a 0.8.0 cache with display labels only.
	m.mu.Lock()
	for i, n := range m.nodes {
		copy := *n
		copy.GroupBase = ""
		m.nodes[i] = &copy
	}
	err = m.saveNodesCacheLocked()
	m.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for _, idx := range []int{0, 1, 0} {
		restarted, _ := selectionManager(t, m.DataDir())
		restarted.httpClient = client
		got, _, err := restarted.RefreshSubscription(t.Context(), nodes[idx].SourceID)
		if err != nil || len(got) != 2 || got[0].Group != "Same #1" || got[1].Group != "Same #2" {
			t.Fatalf("duplicate group labels changed on partial refresh: %v", err)
		}
	}
}

func TestTVBootDefault(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		tv, want     bool
	}{
		{"fresh TV", "", true, true},
		{"fresh phone", "", false, false},
		{"legacy TV", "{}", true, true},
		{"disabled TV", `{"auto_start":false}`, true, false},
		{"enabled phone", `{"auto_start":true}`, false, true},
		{"corrupt TV", "{", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.config != "" {
				if err := os.WriteFile(filepath.Join(dir, "user_config.json"), []byte(tc.config), 0600); err != nil {
					t.Fatal(err)
				}
			}
			mgr, err := NewAndroidManager(dir, tc.tv)
			if err != nil {
				t.Fatal(err)
			}
			defer mgr.Close()
			if got := mgr.GetConfig().AutoStart; got != tc.want {
				t.Fatalf("auto_start=%v", got)
			}
		})
	}
}

func TestVideoTransportMigration(t *testing.T) {
	for input, want := range map[string]string{`{"tv_video_tcp":true}`: "tcp", `{"tv_video_tcp":false}`: "auto", `{"video_transport":"free","tv_video_tcp":true}`: "free"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "user_config.json"), []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		mgr, err := NewAndroidManager(dir, true)
		if err != nil {
			t.Fatal(err)
		}
		cfg := mgr.GetConfig()
		mgr.Close()
		if cfg.VideoTransport != want {
			t.Fatal(cfg.VideoTransport)
		}
		bad := "invalid"
		if (settingsPatch{VideoTransport: &bad}).apply(&cfg) == nil || cfg.VideoTransport != want {
			t.Fatal("invalid option")
		}
	}
}
