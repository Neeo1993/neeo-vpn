package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

func TestAPIAuthMiddleware_EnforcesTokenHostOriginAndContentType(t *testing.T) {
	const tok = "test-secret-token-123"
	base := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	h := apiAuthMiddleware(base, ServeOptions{
		AuthToken:    tok,
		ExpectedHost: "127.0.0.1:19870",
	})

	// 1. Missing token -> 401
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19870/api/state", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// 2. Foreign Origin -> 403
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19870/api/routing-mode", strings.NewReader(`{"mode":"direct"}`))
	req.Header.Set("X-Neeo-Token", tok)
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on foreign Origin, got %d", rec.Code)
	}

	// 3. POST with text/plain -> 415
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19870/api/routing-mode", strings.NewReader(`{"mode":"direct"}`))
	req.Header.Set("X-Neeo-Token", tok)
	req.Header.Set("Content-Type", "text/plain")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on text/plain POST, got %d", rec.Code)
	}

	// 4. Valid request -> 200 with Cache-Control: no-store
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19870/api/routing-mode", strings.NewReader(`{"mode":"proxy"}`))
	req.Header.Set("X-Neeo-Token", tok)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid request, got %d", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", rec.Header().Get("Cache-Control"))
	}
}

func TestAndroidUIOriginAndDocument(t *testing.T) {
	const host = "127.0.0.1:19870"
	const token = "test-session-secret"
	h := apiAuthMiddleware(uiPage(true, false), ServeOptions{AuthToken: token, ExpectedHost: host, ExactHost: true})
	for _, tt := range []struct {
		url  string
		want int
	}{
		{"http://" + host + "/", http.StatusOK},
		{"http://127.0.0.1:19871/", http.StatusForbidden},
		{"http://localhost:19870/", http.StatusForbidden},
		{"http://" + host + "/?token=other", http.StatusNotFound},
		{"http://" + host + "/other", http.StatusNotFound},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tt.url, nil))
		if w.Code != tt.want {
			t.Errorf("%s returned %d, want %d", tt.url, w.Code, tt.want)
		}
		if w.Code != http.StatusOK {
			continue
		}
		for _, directive := range []string{"frame-src 'none'", "frame-ancestors 'none'", "connect-src 'self'", "base-uri 'none'"} {
			if !strings.Contains(w.Header().Get("Content-Security-Policy"), directive) {
				t.Errorf("missing Android CSP directive %s", directive)
			}
		}
		if !strings.Contains(w.Body.String(), "<html data-android ") || strings.Contains(w.Body.String(), token) {
			t.Error("expected Android page without a session token")
		}
	}
	w := httptest.NewRecorder()
	uiPage(false, false).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/?token=browser", nil))
	if w.Code != http.StatusOK || w.Body.String() != desktopAppHTML {
		t.Fatal("desktop browser bootstrap changed")
	}
	if w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("Cache-Control") != "no-store" ||
		w.Header().Get("Referrer-Policy") != "no-referrer" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("missing desktop security headers: %v", w.Header())
	}
	w404 := httptest.NewRecorder()
	uiPage(false, false).ServeHTTP(w404, httptest.NewRequest(http.MethodGet, "/unknown", nil))
	if w404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown desktop path, got %d", w404.Code)
	}
	w405 := httptest.NewRecorder()
	uiPage(false, false).ServeHTTP(w405, httptest.NewRequest(http.MethodPost, "/", nil))
	if w405.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /, got %d", w405.Code)
	}
}

func TestAndroidNonCompactStateRedactsSecrets(t *testing.T) {
	m, _ := setupSelection(t)
	cfg := m.GetConfig()
	cfg.SubscriptionURLs = []string{"https://panel.example/api/sub/PathTokenSecret999"}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	m.SetAndroidHooks(&AndroidHooks{})
	w := httptest.NewRecorder()
	uiMux(m, true).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	body := w.Body.String()
	if strings.Contains(body, "PathTokenSecret999") || strings.Contains(body, "vless://") {
		t.Fatal("Android non-compact /api/state exposed subscription URL or raw node URI")
	}
}

func TestAddConfigProfile_RejectsLocalFilePathAndHTML(t *testing.T) {
	tmp := t.TempDir()
	secretFile := filepath.Join(tmp, "secret.txt")
	_ = os.WriteFile(secretFile, []byte("TOP_SECRET_MARKER"), 0o600)

	mgr, err := NewManager(filepath.Join(tmp, "data"), nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	// H03: Local file path must be rejected
	if _, _, err := mgr.AddConfigProfile(context.Background(), "bad", secretFile, ""); err == nil {
		t.Fatalf("expected local file path to be rejected in AddConfigProfile")
	}

	// H07: HTML error page served with HTTP 200 must be rejected
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<!DOCTYPE html><html><body>502 Bad Gateway</body></html>"))
	}))
	defer srv.Close()
	if _, _, err := mgr.AddConfigProfile(context.Background(), "html", srv.URL+"/bad.conf", ""); err == nil {
		t.Fatalf("expected HTML response to be rejected in AddConfigProfile")
	}
}

func TestCorruptUserConfig_DoesNotAutoConnectOrOverwrite(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "user_config.json")
	_ = os.WriteFile(cfgPath, []byte("{corrupt json"), 0o600)

	mgr, err := NewManager(tmp, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	if _, err := os.Stat(cfgPath + ".corrupt"); err != nil {
		t.Fatalf("expected backup user_config.json.corrupt to be created: %v", err)
	}
	started, err := mgr.AutoConnectIfEnabled(context.Background())
	if err != nil || started {
		t.Fatalf("expected AutoConnectIfEnabled to be paused on corrupt config, got started=%v err=%v", started, err)
	}
}

func TestSelectNode_DoesNotSwitchOperatorOnSourceMismatch(t *testing.T) {
	nodes := []*subparser.Node{
		{ID: "id-b", Name: "DE-1", SourceID: "sub-b"},
	}
	// User pinned node from sub-a, which temporarily failed; must NOT jump to sub-b even if name matches.
	if got := selectNode(nodes, "id-a", "DE-1", "sub-a"); got != nil {
		t.Fatalf("expected nil when pinned source sub-a is absent, got %+v", got)
	}
}

func TestRedactSecrets_StripsTokensURIsAndUUIDs(t *testing.T) {
	raw := `loaded https://sub.example.com/get?token=SECRET123 vless://11111111-2222-3333-4444-555555555555@host:443#A Bearer abcdef`
	out := engine.RedactSecrets(raw)
	for _, leak := range []string{"SECRET123", "11111111-2222-3333-4444-555555555555", "abcdef", "vless://"} {
		if strings.Contains(out, leak) {
			t.Fatalf("secret %q leaked in redacted output: %s", leak, out)
		}
	}
}

func TestSaveConfig_ClampsOverflowRefreshHours(t *testing.T) {
	tmp := t.TempDir()
	mgr, err := NewManager(tmp, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	cfg := mgr.GetConfig()
	cfg.ConfRefreshHours = 999999999999
	cfg.SubRefreshHours = 999999999999
	cfg.GeoRefreshHours = 999999999999
	if err := mgr.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	saved := mgr.GetConfig()
	if saved.ConfRefreshHours > maxRefreshHours || saved.SubRefreshHours > maxRefreshHours || saved.GeoRefreshHours > maxRefreshHours {
		t.Fatalf("expected refresh hours to be clamped to %d, got %+v", maxRefreshHours, saved)
	}
}
