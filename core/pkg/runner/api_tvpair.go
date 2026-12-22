package runner

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/tvpair"
)

// Resolve an opaque selection against the current catalog at scan time.
// A local group may contain Naive servers supplied by a remote subscription.
func (m *Manager) pairingSource(key string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.HasPrefix(key, "node:") {
		for _, n := range m.nodes {
			if n != nil && n.Protocol == subparser.ProtocolNaive && n.SourceID != manualSourceID &&
				"node:"+n.SourceID+":"+n.ID == key {
				for _, url := range m.cfg.SubscriptionURLs {
					if subscriptionSourceID(url) == n.SourceID {
						return n.RawURI
					}
				}
			}
		}
		return ""
	}
	for _, raw := range m.cfg.SubscriptionURLs {
		if sourceKey("subscription", raw) == key {
			return raw
		}
	}
	for _, raw := range m.cfg.ManualNodeURIs {
		if sourceKey(manualSourceID, raw) == key {
			return raw
		}
	}
	return ""
}

// The UI server remains loopback-only. A separate, short-lived TLS listener
// receives one source and never exposes the settings API on the LAN.
func registerPairingAPI(mux *http.ServeMux, m *Manager) {
	var mu sync.Mutex
	var receiver *tvpair.Receiver
	var id string
	var timer *time.Timer
	stop := func() {
		if receiver != nil {
			timer.Stop()
			receiver.Close()
			receiver = nil
			id = ""
		}
	}
	if m.lifeCtx != nil {
		context.AfterFunc(m.lifeCtx, func() { mu.Lock(); defer mu.Unlock(); stop() })
	}
	mux.HandleFunc("/api/android/pair", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Action, ID, IP, Key, Code string }
		fail := func() { writeJSON(w, 400, map[string]bool{"ok": false}) }
		if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil {
			fail()
			return
		}
		m.mu.Lock()
		hooks := m.androidHooks
		m.mu.Unlock()
		if hooks == nil || hooks.TV == (req.Action == "send") {
			fail()
			return
		}
		if req.Action == "send" {
			if raw := m.pairingSource(req.Key); raw != "" && tvpair.Send(r.Context(), req.Code, raw) == nil {
				writeJSON(w, 200, map[string]bool{"ok": true})
				return
			}
			fail()
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if m.lifeCtx != nil && m.lifeCtx.Err() != nil {
			fail()
			return
		}
		if req.Action == "start" {
			stop()
			next, err := tvpair.Listen(req.IP)
			if err != nil {
				fail()
				return
			}
			receiver = next
			id = rand.Text()
			timer = time.AfterFunc(2*time.Minute, func() {
				mu.Lock()
				defer mu.Unlock()
				if receiver == next {
					stop()
				}
			})
			writeJSON(w, 200, map[string]string{"id": id, "code": next.Code})
			return
		}
		if receiver == nil || id != req.ID {
			fail()
			return
		}
		raw := receiver.Received()
		switch req.Action {
		case "cancel":
			stop()
			writeJSON(w, 200, map[string]bool{"ok": true})
		case "status":
			label, manual := tvpair.Describe(raw)
			writeJSON(w, 200, map[string]any{"host": label, "manual": manual})
		case "accept":
			if raw == "" {
				fail()
				return
			}
			patch := settingsPatch{SourceEdit: &sourceEdit{Add: raw}}
			if err := m.saveConfig(sourceContext(r), UserConfig{}, new(string), &patch); err != nil {
				writeRouteError(w, err, nil)
				return
			}
			stop()
			sourceID := manualSourceID
			if isSubscriptionURL(raw) {
				sourceID = subscriptionSourceID(raw)
			}
			writeJSON(w, 200, map[string]string{"source_id": sourceID})
		default:
			fail()
		}
	})
}
