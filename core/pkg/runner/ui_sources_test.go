package runner

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestOverviewSourceEdits(t *testing.T) {
	m, _ := setupSelection(t)
	h := uiHandler(m, ServeOptions{})
	post := func(edit sourceEdit, confirm string, want int) map[string]any {
		t.Helper()
		body, err := json.Marshal(settingsPatch{SourceEdit: &edit})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "/api/config", strings.NewReader(string(body)))
		req.Header.Set("X-Neeo-Confirm-Disconnect", confirm)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		var resp map[string]any
		if w.Code != want || json.Unmarshal(w.Body.Bytes(), &resp) != nil {
			t.Fatalf("status %d, want %d", w.Code, want)
		}
		return resp
	}
	const a = "https://example.org/a?token=test-token"
	const b = "https://example.org/b"
	if post(sourceEdit{Add: a}, "", 200)["source_id"] != subscriptionSourceID(a) {
		t.Fatal("added source cannot be refreshed independently")
	}
	// Same host, different subscription. A stale UI must not overwrite B.
	first := sourceRows(m.GetConfig())[0]
	post(sourceEdit{Add: b}, "", 200)
	post(sourceEdit{Add: a}, "", 400)
	post(sourceEdit{Add: nodeB}, "", 400)
	post(sourceEdit{Add: a + "\n" + b}, "", 400)
	post(sourceEdit{Add: "not-a-link"}, "", 400)
	post(sourceEdit{Add: "https://"}, "", 400)
	post(sourceEdit{Add: "http://example.org/sub"}, "", 409)
	if !slices.Equal(diskSettings(t, m).SubscriptionURLs, []string{a, b}) {
		t.Fatal("previous subscriptions changed")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/state?compact=1", nil))
	if strings.Contains(w.Body.String(), "test-token") || strings.Contains(w.Body.String(), "vless://") {
		t.Fatal("source credentials exposed to overview")
	}
	var state struct{ Sources []sourceRow }
	if err := json.Unmarshal(w.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Sources) != 4 || state.Sources[0].Name != "example.org" || state.Sources[0].SourceID != subscriptionSourceID(a) || state.Sources[0].Key != first.Key || state.Sources[1].Key == first.Key {
		t.Fatal("missing or ambiguous subscription metadata")
	}
	name := "  Home  "
	post(sourceEdit{Rename: first.Key, Name: &name}, "", 200)
	post(sourceEdit{Rename: state.Sources[2].Key, Name: &name}, "", 400)
	post(sourceEdit{Rename: first.Key, Remove: first.Key, Name: &name}, "", 400)
	post(sourceEdit{Rename: first.Key}, "", 400)
	invalid := strings.Repeat("x", 81)
	post(sourceEdit{Rename: first.Key, Name: &invalid}, "", 400)
	copy := m.GetConfig()
	delete(copy.SubscriptionNames, first.SourceID)
	if names := m.GetConfig().SubscriptionNames; len(names) != 1 || names[first.SourceID] != "Home" {
		t.Fatal("failed edit or external config copy changed group names")
	}
	reset := ""
	post(sourceEdit{Rename: first.Key, Name: &reset}, "", 200)
	if len(diskSettings(t, m).SubscriptionNames) != 0 {
		t.Fatal("empty name did not restore provider title")
	}
	post(sourceEdit{Rename: first.Key, Name: &name}, "", 200)
	post(sourceEdit{Remove: first.Key}, "", 200)
	post(sourceEdit{Rename: first.Key, Name: &name}, "", 400)
	if len(diskSettings(t, m).SubscriptionNames) != 0 {
		t.Fatal("orphan alias after removal")
	}
	post(sourceEdit{Remove: first.Key}, "", 400)
	if !slices.Equal(diskSettings(t, m).SubscriptionURLs, []string{b}) {
		t.Fatal("unrelated subscription removed")
	}
	post(sourceEdit{Remove: state.Sources[1].Key}, "", 200)
	if len(m.GetConfig().SubscriptionURLs) != 0 {
		t.Fatal("last subscription retained")
	}
	if _, err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	manual := state.Sources[2]
	ask := post(sourceEdit{Remove: manual.Key}, "", 409)
	if ask["confirm_node_id"] != manual.NodeID || len(m.Nodes()) != 2 {
		t.Fatal("active node not protected")
	}
	post(sourceEdit{Remove: manual.Key}, state.Sources[3].NodeID, 409)
	post(sourceEdit{Remove: manual.Key}, manual.NodeID, 200)
	cfg := diskSettings(t, m)
	if !cfg.NodeSelectionRequired || !slices.Equal(cfg.ManualNodeURIs, []string{nodeB}) {
		t.Fatal("unexpected selection or manual entries")
	}
	post(sourceEdit{Add: nodeA}, "", 200)
	if !slices.Equal(diskSettings(t, m).ManualNodeURIs, []string{nodeB, nodeA}) || len(m.Nodes()) != 2 {
		t.Fatal("manual add should append immediately")
	}
}

func TestOverviewEditsCannotReplaceLists(t *testing.T) {
	cfg := UserConfig{ManualNodeURIs: []string{nodeA}}
	patch := settingsPatch{ManualNodeURIs: &[]string{}, SourceEdit: &sourceEdit{Add: nodeB}}
	if err := patch.apply(&cfg); err == nil || !slices.Equal(cfg.ManualNodeURIs, []string{nodeA}) {
		t.Fatal("ambiguous request accepted")
	}
}

func TestGroupRefreshAPIAndPreferences(t *testing.T) {
	m, _ := selectionManager(t, t.TempDir())
	cfg := m.GetConfig()
	cfg.AutoCheckUpdates = false
	cfg.SubscriptionURLs = []string{"https://example.test/first", "https://example.test/second"}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	hits := map[string]int{}
	m.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hits[r.URL.Path]++
		body := nodeA
		if r.URL.Path == "/second" {
			body = nodeB
		}
		resp := textResponse(r, body)
		resp.Header.Set("Profile-Title", "Same")
		return resp, nil
	})}
	h := uiHandler(m, ServeOptions{})
	post := func(path, body string, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s: got %d, want %d", path, w.Code, status)
		}
		if status == http.StatusBadRequest {
			var reply struct {
				Error   string   `json:"error"`
				Problem *problem `json:"problem"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil || reply.Error == "" || reply.Problem == nil || reply.Problem.Code != "subscription" {
				t.Fatalf("missing subscription problem: %s", w.Body)
			}
			want := "missingSubscription"
			if body == `{"source_id":"unknown"}` {
				want = "unknownSubscription"
			}
			if reply.Problem.DetailCode != want {
				t.Fatalf("subscription detail = %q, want %q", reply.Problem.DetailCode, want)
			}
		}
	}
	const all = "/api/refresh-nodes?compact=1"
	const single = all + "&scope=single"
	post(all, "", 200)
	if len(m.Nodes()) != 2 {
		t.Fatal("initial load failed")
	}
	first := sourceRows(cfg)[0]
	for _, body := range []string{"", "{}", "null", `{"source_id":" "}`, `{"source_id":`, `{"source_id":42}`, `{"sourceId":"first"}`, `{"source_id":"unknown"}`} {
		post(single, body, 400)
	}
	post(all, `{"source_id":false}`, 400)
	post("/api/config", `{"source_edit":{"rename":"`+first.Key+`","name":"Работа"}}`, 200)
	post("/api/config", `{"sidebar_collapsed":true}`, 200)
	post(single, `{"source_id":"`+first.SourceID+`"}`, 200)
	if hits["/first"] != 2 || hits["/second"] != 1 || len(hits) != 2 {
		t.Fatalf("unexpected fetches: %v", hits)
	}
	if nodes := m.Nodes(); len(nodes) != 2 || nodes[0].Group != "Same #1" || nodes[1].Group != "Same #2" {
		t.Fatal("alias changed provider labels or lost another group")
	}
	restarted, _ := selectionManager(t, m.DataDir())
	restored := restarted.GetConfig()
	if !restored.SidebarCollapsed || restored.SubscriptionNames[first.SourceID] != "Работа" ||
		!slices.Equal(restored.SubscriptionURLs, cfg.SubscriptionURLs) {
		t.Fatal("preferences or sources changed on restart")
	}
}

func TestSingleSubscriptionRefreshFailureReportsError(t *testing.T) {
	m, _ := selectionManager(t, t.TempDir())
	cfg := m.GetConfig()
	cfg.AutoCheckUpdates = false
	cfg.SubscriptionURLs = []string{"https://example.test/ok", "https://example.test/broken"}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	m.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/broken" {
			return &http.Response{StatusCode: 502, Body: io.NopCloser(strings.NewReader("bad gateway")), Header: http.Header{}, Request: r}, nil
		}
		return textResponse(r, nodeA), nil
	})}
	h := uiHandler(m, ServeOptions{})
	okSrc := sourceRows(cfg)[0]
	brokenSrc := sourceRows(cfg)[1]

	// Refresh working subscription first so m.Nodes() is non-empty.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/refresh-nodes?compact=1&scope=single", strings.NewReader(`{"source_id":"`+okSrc.SourceID+`"}`))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || len(m.Nodes()) != 1 {
		t.Fatalf("ok single refresh failed: %d", w.Code)
	}

	// Refresh newly added broken subscription must fail with 400 + problem, not 200 OK.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/refresh-nodes?compact=1&scope=single", strings.NewReader(`{"source_id":"`+brokenSrc.SourceID+`"}`))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"problem"`) {
		t.Fatalf("expected 400 with problem for broken new subscription, got %d: %s", w.Code, w.Body.String())
	}
	if len(m.Nodes()) != 1 {
		t.Fatal("existing subscription nodes were lost")
	}
}
