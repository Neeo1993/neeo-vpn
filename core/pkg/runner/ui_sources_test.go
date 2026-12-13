package runner

import (
	"encoding/json"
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
	post(sourceEdit{Add: a}, "", 200)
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
	post(sourceEdit{Remove: first.Key}, "", 200)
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
