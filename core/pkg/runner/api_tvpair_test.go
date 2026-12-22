package runner

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

func TestLocalPairingSelection(t *testing.T) {
	const raw = "naive+https://demo:example%2Btest@example.invalid:443?padding=1#Living%20room"
	const url = "https://example.invalid/sub"
	n, err := subparser.ParseNodeURI(raw)
	if err != nil {
		t.Fatal("parse")
	}
	n.SourceID = subscriptionSourceID(url)
	phone := new(Manager)
	phone.nodes = []*subparser.Node{n}
	phone.cfg.SubscriptionURLs = []string{url}
	phone.cfg.ManualNodeURIs = []string{raw}
	key := "node:" + n.SourceID + ":" + n.ID
	if phone.pairingSource(key) != raw || phone.pairingSource(sourceKey("manual", raw)) != raw || phone.pairingSource(sourceKey("subscription", url)) != url {
		t.Fatal("wrong selection")
	}
	phone.cfg.SubscriptionURLs = nil
	if phone.pairingSource(key) != "" || phone.pairingSource(raw) != "" {
		t.Fatal("stale or raw selection")
	}
	tv, err := NewAndroidManager(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer tv.Close()
	tv.SetAndroidHooks(&AndroidHooks{TV: true})
	if !tv.IsAndroidTV() {
		t.Fatal("expected TV hooks")
	}
	w := httptest.NewRecorder()
	uiMux(tv, true).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if body := w.Body.String(); !strings.Contains(body, "<html data-android data-tv ") || !strings.Contains(body, `content="width=1080"`) {
		t.Fatal("TV HTML must carry data-tv and viewport before scripts run")
	}
	patch := settingsPatch{SourceEdit: &sourceEdit{Add: raw}}
	if err := tv.saveConfig(context.Background(), UserConfig{}, new(string), &patch); err != nil {
		t.Fatal(err)
	}
	if got := tv.Nodes(); len(got) != 1 || got[0].SourceID != "manual" || got[0].Protocol != subparser.ProtocolNaive || got[0].RawURI != raw {
		t.Fatal("missing local server")
	}
	if tv.saveConfig(context.Background(), UserConfig{}, new(string), &patch) == nil {
		t.Fatal("duplicate accepted")
	}
}
