package runner

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestIsNewerVersion(t *testing.T) {
	cases := []struct {
		cand string
		cur  string
		want bool
	}{
		{"v0.5", "0.5.0", false},
		{"0.5.0", "0.5", false},
		{"v0.5.1", "0.5.0", true},
		{"v0.6", "0.5.0", true},
		{"v0.10.0", "0.5.0", true},
		{"v1.0", "0.5.0", true},
		{"v0.4.9", "0.5.0", false},
		{"v0.5.0", "0.5.0-beta1", true},
		{"v0.5.0-beta1", "0.5.0", false},
		{"", "0.5.0", false},
	}
	for _, tc := range cases {
		if got := isNewerVersion(tc.cand, tc.cur); got != tc.want {
			t.Errorf("isNewerVersion(%q, %q) = %v, want %v", tc.cand, tc.cur, got, tc.want)
		}
	}
}

func TestFetchLatestRelease(t *testing.T) {
	mockClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body: io.NopCloser(strings.NewReader(`{
					"tag_name": "v0.6",
					"html_url": "https://github.com/Neeo1993/neeo-vpn/releases/tag/v0.6",
					"assets": [
						{"name": "neeo-vpn-setup.exe", "browser_download_url": "https://github.com/Neeo1993/neeo-vpn/releases/download/v0.6/neeo-vpn-setup.exe"}
					]
				}`)),
			}, nil
		}),
	}

	info := fetchLatestRelease(context.Background(), mockClient, ReleasesLatestAPIURL, "0.5.0")
	if info.Error != "" {
		t.Fatalf("unexpected error: %s", info.Error)
	}
	if !info.Available {
		t.Fatalf("expected update to be available for v0.6 over 0.5.0")
	}
	if info.LatestVersion != "0.6" {
		t.Fatalf("latest=%q, want 0.6", info.LatestVersion)
	}
	if info.DownloadURL != "https://github.com/Neeo1993/neeo-vpn/releases/download/v0.6/neeo-vpn-setup.exe" {
		t.Fatalf("unexpected download URL: %q", info.DownloadURL)
	}
}

func TestNodesCachePersistenceAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	mgr1, err := NewManager(dir, nil)
	if err != nil {
		t.Fatalf("NewManager 1: %v", err)
	}
	cfg := mgr1.GetConfig()
	cfg.AutoCheckUpdates = false
	cfg.ManualNodeURIs = []string{"naive+https://user:pass@example.com:443#TestNaive"}
	if err := mgr1.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	nodes, _, err := mgr1.RefreshNodes(context.Background())
	if err != nil || len(nodes) != 1 {
		t.Fatalf("RefreshNodes: err=%v len=%d", err, len(nodes))
	}
	mgr1.Close()

	// Recreate manager (simulates app restart / update) — nodes must be loaded immediately without RefreshNodes!
	mgr2, err := NewManager(dir, nil)
	if err != nil {
		t.Fatalf("NewManager 2: %v", err)
	}
	defer mgr2.Close()
	if got := mgr2.Nodes(); len(got) != 1 || got[0].Name != "TestNaive" {
		t.Fatalf("expected persisted node TestNaive after restart, got %+v", got)
	}
}

func TestIsAllowedExternalURL(t *testing.T) {
	allowed := []string{
		RepoPageURL,
		RepoPageURL + "/blob/main/LICENSE",
		SupportBotURL,
	}
	for _, u := range allowed {
		if !isAllowedExternalURL(u) {
			t.Errorf("isAllowedExternalURL(%q) = false, want true", u)
		}
	}
	blocked := []string{
		"",
		"https://example.com",
		"https://t.me/other_bot",
		"https://github.com/Neeo1993/neeo-vpn-evil",
		"javascript:alert(1)",
	}
	for _, u := range blocked {
		if isAllowedExternalURL(u) {
			t.Errorf("isAllowedExternalURL(%q) = true, want false", u)
		}
	}
}

func TestDebugModeAlwaysEnabled(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(dir, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	if !mgr.GetConfig().DebugMode {
		t.Fatalf("expected DebugMode=true by default")
	}
	cfg := mgr.GetConfig()
	cfg.AutoCheckUpdates = false
	cfg.DebugMode = false
	if err := mgr.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	if !mgr.GetConfig().DebugMode {
		t.Fatalf("expected DebugMode to remain forced true after SaveConfig(false)")
	}
}
