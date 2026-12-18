package runner

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

func TestRevisionAndPartialSettings(t *testing.T) {
	m, _ := setupSelection(t)
	h := uiHandler(m, ServeOptions{})
	call := func(method, path, body string) map[string]any {
		t.Helper()
		r := httptest.NewRequest(method, "/api/"+path, strings.NewReader(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var got map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatalf("%s returned %d", path, w.Code)
		}
		return got
	}
	start := call("GET", "state?compact=1", "")
	path := "state?compact=1&config=" + start["config_rev"].(string) + "&nodes=" + start["nodes_rev"].(string)
	next := call("GET", path, "")
	if _, ok := next["nodes"]; ok || next["config"] != nil || next["conf"] != nil || next["status"] == nil {
		t.Fatal("repeated snapshot")
	}
	if _, ok := start["config"].(map[string]any)["configs"].([]any)[0].(map[string]any)["raw_cache"]; ok {
		t.Fatal("profile leaked to overview")
	}
	tray := call("GET", "tray", "")
	trayCfg := tray["config"].(map[string]any)
	if len(tray) != 2 || len(trayCfg) > 7 || trayCfg["language"] != "system" || trayCfg["subscription_urls"] != nil {
		t.Fatal("unexpected tray data")
	}
	call("POST", "config", `{"theme":"dark","language":"en","auto_connect":false,"conf_refresh_hours":0,"active_config_id":"two"}`)
	cfg := diskSettings(t, m)
	if cfg.Theme != "dark" || cfg.Language != "en" || cfg.AutoConnect || cfg.ConfRefreshHours != 0 || cfg.ActiveConfigID != "one" || len(cfg.ManualNodeURIs) != 2 || len(cfg.Configs) != 2 {
		t.Fatal("lost unrelated settings")
	}
	if v := call("GET", path, ""); v["config"] == nil || v["nodes_rev"] != start["nodes_rev"] {
		t.Fatal("unexpected revision after theme change")
	}
	call("POST", "config", `{"manual_node_uris":[]}`)
	if len(diskSettings(t, m).ManualNodeURIs) != 0 || call("GET", path, "")["nodes_rev"] == start["nodes_rev"] {
		t.Fatal("explicit clear ignored")
	}
	if call("GET", "state", "")["conf"] == nil {
		t.Fatal("legacy snapshot missing")
	}
}

func TestSettingsBodyBoundaries(t *testing.T) {
	m, _ := setupSelection(t)
	h := uiHandler(m, ServeOptions{})
	for _, tc := range []struct {
		n       int
		chunked bool
		want    int
	}{{4<<20 + 1, false, 200}, {8 << 20, false, 200}, {8<<20 + 1, false, 413}, {8<<20 + 1, true, 413}} {
		body := `{"theme":"dark"}`
		if tc.want == 413 {
			body = `{"theme":"light"}`
		}
		r := httptest.NewRequest("POST", "/api/config", strings.NewReader(body+strings.Repeat(" ", tc.n-len(body))))
		if tc.chunked {
			r.ContentLength = -1
			r.TransferEncoding = []string{"chunked"}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want || diskSettings(t, m).Theme != "dark" {
			t.Fatal(tc, w.Code)
		}
	}
	// A profile over the decoded limit still fits within the JSON envelope.
	r := httptest.NewRequest("POST", "/api/configs/add", strings.NewReader(`{"raw":"`+strings.Repeat("x", maxTextBytes+1)+`"}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusRequestEntityTooLarge || len(m.GetConfig().Configs) != 2 {
		t.Fatal(w.Code)
	}
}

func TestStreamAndBatchPing(t *testing.T) {
	m, _ := setupSelection(t)
	if _, _, err := m.RefreshNodes(t.Context()); err != nil {
		t.Fatal(err)
	}
	h := uiHandler(m, ServeOptions{})
	// Select no matching IDs so this test never contacts a server.
	for _, q := range []string{"", "?stream=1"} {
		r := httptest.NewRequest("POST", "/api/ping"+q, strings.NewReader(`{"node_ids":["unknown"]}`))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || (q != "" && !strings.Contains(w.Body.String(), `"done":true`)) || (q == "" && !strings.Contains(w.Body.String(), `"results":[]`)) {
			t.Fatal(w.Body.String())
		}
	}
}

func TestStreamPingForOneLocalNode(t *testing.T) {
	m, _ := selectionManager(t, t.TempDir())
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	m.mu.Lock()
	m.nodes = []*subparser.Node{{ID: "tcp", Name: "Local", Server: "127.0.0.1", Port: uint16(ln.Addr().(*net.TCPAddr).Port), Password: "private", Transport: subparser.TransportConfig{Type: "xhttp"}}, {ID: "other", Server: "127.0.0.1"}}
	m.mu.Unlock()
	handler := uiHandler(m, ServeOptions{})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/state?compact=1", nil))
	if strings.Contains(w.Body.String(), "private") || !strings.Contains(w.Body.String(), `"transport_type":"xhttp"`) {
		t.Fatal("incorrect server row")
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()
	resp, err := srv.Client().Post(srv.URL+"/api/ping?stream=1", "application/json", strings.NewReader(`{"mode":"tcp","node_ids":["tcp"]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	if !sc.Scan() || !strings.Contains(sc.Text(), `"node_id":"tcp"`) || strings.Contains(sc.Text(), `"error"`) {
		t.Fatal(sc.Text())
	}
	if !sc.Scan() || sc.Text() != `{"done":true}` || sc.Scan() || sc.Err() != nil {
		t.Fatal("invalid ping stream")
	}
}

func TestThemeSaveWithLargeProfiles(t *testing.T) {
	m, _ := setupSelection(t)
	text := strings.Repeat("# example\n", 450000) + "[Rule]\nFINAL,PROXY"
	m.mu.Lock()
	for i := range m.cfg.Configs {
		m.cfg.Configs[i].RawCache = text
	}
	m.mu.Unlock()
	h := uiHandler(m, ServeOptions{})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/api/config", strings.NewReader(`{"theme":"dark"}`)))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	cfg := diskSettings(t, m)
	if cfg.Theme != "dark" || len(cfg.Configs) != 2 || cfg.Configs[0].RawCache != text || cfg.Configs[1].RawCache != text {
		t.Fatal("profile damaged by patch")
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/state?compact=1", nil))
	if w.Body.Len() > 10000 {
		t.Fatal("large profile in summary")
	}
}

func TestLocalizedNoticesKeepLegacyData(t *testing.T) {
	m, _ := setupSelection(t)
	cfg := m.GetConfig()
	p := &cfg.Configs[0]
	p.Result = "Обновление не применено. истекло время загрузки"
	p.Diagnostics = []string{"Модуль «Example» пропущен. не удалось получить ответ от источника", "Country.mmdb. Используется сохранённая база. истекло время загрузки"}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.lastWarnings = []string{"Подписка 2. HTTP 503"}
	m.mu.Unlock()
	w := httptest.NewRecorder()
	m.serveState(w, nil)
	var state struct {
		Config      UserConfig
		Warnings    []string
		Messages    []uiNotice            `json:"warning_messages"`
		Diagnostics map[string][]uiNotice `json:"diagnostic_messages"`
		Reasons     map[string]string     `json:"result_reasons"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	if state.Config.Configs[0].ResultCode != resultFailed || state.Config.Configs[0].Result != p.Result || state.Reasons[p.ID] != "timeout" {
		t.Fatal("lost legacy result or localized reason")
	}
	if len(state.Messages) != 1 || state.Messages[0] != (uiNotice{Code: "subscription", Value: "2", Count: "HTTP 503"}) || state.Warnings[0] != "Подписка 2. HTTP 503" {
		t.Fatal("subscription warning changed")
	}
	d := state.Diagnostics[p.ID]
	if len(d) != 2 || d[0] != (uiNotice{Code: "moduleSkipped", Value: "Example", Reason: "unavailable"}) || d[1].Code != "databaseCached" || d[1].Value != "Country.mmdb" {
		t.Fatalf("unexpected diagnostics: %+v", d)
	}
	if m.GetConfig().Configs[0].ResultCode != "" || diskSettings(t, m).Configs[0].ResultCode != "" {
		t.Fatal("UI read changed persisted profile")
	}
}
