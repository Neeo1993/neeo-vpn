package runner

import (
	"context"
	"io"
	"net/http"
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
