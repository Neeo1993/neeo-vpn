package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/ruleset"
)

func TestFetchLatestReleaseOversizedBodyNoPanic(t *testing.T) {
	// Construct valid JSON of length exactly (2<<20)+1 bytes.
	prefix := `{"tag_name":"v0.8.0","body":"`
	suffix := `"}`
	padLen := (2 << 20) + 1 - len(prefix) - len(suffix)
	payload := []byte(prefix + strings.Repeat("a", padLen) + suffix)
	if len(payload) != (2<<20)+1 {
		t.Fatalf("unexpected payload length %d", len(payload))
	}

	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader(payload)),
				Request:    req,
			}, nil
		}),
	}
	info := fetchLatestRelease(context.Background(), client, ReleasesLatestAPIURL, "0.7.5")
	if info.Error == "" {
		t.Fatal("expected error for oversized GitHub API response")
	}
}

func TestServeTrayIncludesRouteInfo(t *testing.T) {
	m, _ := setupSelection(t)
	cfg := m.GetConfig()
	cfg.RoutingMode = "config"
	cfg.ActiveConfigID = "prof-1"
	cfg.Configs = []ConfigProfile{{ID: "prof-1", Name: "RU-NET"}}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/tray", nil)
	m.serveTray(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Config UserConfig `json:"config"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Config.RoutingMode != "config" || payload.Config.ActiveConfigID != "prof-1" {
		t.Fatalf("missing routing info in /api/tray: %+v", payload.Config)
	}
	if len(payload.Config.Configs) != 1 || payload.Config.Configs[0].Name != "RU-NET" {
		t.Fatalf("missing active profile name in /api/tray: %+v", payload.Config.Configs)
	}
}

func TestGeoMigration080PromptAndDismiss(t *testing.T) {
	m, err := NewManager(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// Fresh config with no profiles and empty URLs -> no prompt.
	if shouldPromptGeoMigration080(m.GetConfig()) {
		t.Fatal("fresh empty config should not prompt")
	}

	// Legacy GeoLite2 URLs -> should prompt.
	cfg := m.GetConfig()
	cfg.CountryMMDBURL = "https://example.com/old-country.mmdb"
	cfg.ASNMMDBURL = "https://example.com/old-asn.mmdb"
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if !shouldPromptGeoMigration080(m.GetConfig()) {
		t.Fatal("expected prompt for legacy GeoLite2 URLs")
	}

	// Dismiss marks prompted=true permanently and survives subsequent SaveConfig.
	if err := m.DismissGeoMigration080(); err != nil {
		t.Fatal(err)
	}
	if shouldPromptGeoMigration080(m.GetConfig()) {
		t.Fatal("should not prompt after dismiss")
	}
	cfg2 := m.GetConfig()
	cfg2.GeoMigration080Prompted = false // Simulate stale UI form save
	if err := m.SaveConfig(cfg2); err != nil {
		t.Fatal(err)
	}
	if !m.GetConfig().GeoMigration080Prompted {
		t.Fatal("SaveConfig must preserve GeoMigration080Prompted")
	}

	// Config already on new defaults -> no prompt even if flag is false.
	alreadyNew := UserConfig{
		CountryMMDBURL: presetCountryMMDBURL,
		ASNMMDBURL:     presetASNMMDBURL,
		Configs:        []ConfigProfile{{ID: "1", Name: "RU-NET"}},
	}
	if shouldPromptGeoMigration080(alreadyNew) {
		t.Fatal("already-migrated URLs should not prompt")
	}
}

func TestRuleSetSkippedWarningWithoutReject(t *testing.T) {
	raw := "DOMAIN-SUFFIX,example.com\nDOMAIN-REGEX,^foo.*\nIP-ASN,57976\nIP-ASN,AS57976\n"
	c := ruleset.NewCacheManager(t.TempDir())
	c.DirectClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(raw)),
				Request:    req,
			}, nil
		}),
	}
	path, stats, _, err := c.Refresh("https://example.test/list.txt", false)
	if err != nil {
		t.Fatalf("valid list with unsupported directive was rejected: %v", err)
	}
	if path == "" || stats.DomainSuffixes != 1 || stats.Unsupported != 1 || stats.Skipped != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if len(stats.ASNs) != 1 || stats.ASNs[0] != "57976" {
		t.Fatalf("expected deduplicated ASNs, got %v", stats.ASNs)
	}
}

func TestRefreshSingleSubscription(t *testing.T) {
	m, err := NewManager(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	const (
		subA = "https://sub-a.example.test/list"
		subB = "https://sub-b.example.test/list"
	)
	hitsA, hitsB := 0, 0
	nodeA := "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443#NodeA1\n"
	nodeB := "vless://22222222-2222-2222-2222-222222222222@2.2.2.2:443#NodeB1\n"
	m.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			hdr := make(http.Header)
			var body string
			switch req.URL.String() {
			case subA:
				hitsA++
				hdr.Set("Profile-Title", "SubA")
				body = nodeA
			case subB:
				hitsB++
				hdr.Set("Profile-Title", "SubB")
				body = nodeB
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Header: hdr, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
			}
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
		}),
	}

	cfg := m.GetConfig()
	cfg.SubscriptionURLs = []string{subA, subB}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	if nodes, _, err := m.RefreshNodes(context.Background()); err != nil || len(nodes) != 2 {
		t.Fatalf("initial RefreshNodes: nodes=%d err=%v", len(nodes), err)
	}
	if hitsA != 1 || hitsB != 1 {
		t.Fatalf("expected 1 hit each, got A=%d B=%d", hitsA, hitsB)
	}

	// Update only SubA payload and refresh only SubA.
	nodeA = "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443#NodeA2\n"
	nodes, _, err := m.RefreshSubscription(context.Background(), subscriptionSourceID(subA))
	if err != nil {
		t.Fatalf("RefreshSubscription: %v", err)
	}
	if hitsA != 2 || hitsB != 1 {
		t.Fatalf("expected only SubA fetched (A=2, B=1), got A=%d B=%d", hitsA, hitsB)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes preserved, got %d", len(nodes))
	}
	names := map[string]bool{}
	for _, n := range nodes {
		names[n.Name] = true
	}
	if !names["NodeA2"] || !names["NodeB1"] {
		t.Fatalf("unexpected nodes after single-sub refresh: %v", names)
	}
}
