package runner

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/pinger"
)

func registerSubscriptionsAPI(mux *http.ServeMux, mgr *Manager) {
	mux.HandleFunc("/api/ping", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Mode    string   `json:"mode"`
			NodeIDs []string `json:"node_ids,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		mode := pinger.Mode(req.Mode)
		if mode == "" {
			mgr.mu.Lock()
			defMode := strings.TrimSpace(mgr.cfg.DefaultPingMode)
			mgr.mu.Unlock()
			if defMode != "" {
				mode = pinger.Mode(defMode)
			} else {
				mode = pinger.ModeConnect
			}
		}
		if r.URL.Query().Get("stream") == "1" {
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			w.Header().Set("Content-Type", "application/x-ndjson")
			enc := json.NewEncoder(w)
			writer := http.NewResponseController(w)
			pinger.PingStream(ctx, mgr.pingTargets(req.NodeIDs), mode, 6, func(result pinger.Result) {
				if enc.Encode(result) != nil || writer.Flush() != nil {
					cancel()
				}
			})
			if ctx.Err() == nil {
				_ = enc.Encode(map[string]bool{"done": true})
			}
			return
		}
		results := mgr.PingNodesByIDs(r.Context(), mode, req.NodeIDs)
		writeJSON(w, http.StatusOK, map[string]any{"mode": mode, "results": results})
	})

	mux.HandleFunc("/api/refresh-nodes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// A damaged or missing single-group request must never expand to
		// every source. Older clients refresh all with an empty body or {}.
		body, err := io.ReadAll(r.Body)
		var req map[string]string
		scope := r.URL.Query().Get("scope")
		if err != nil || (len(body) > 0 && (json.Unmarshal(body, &req) != nil || req == nil)) ||
			(scope != "" && scope != "single") || len(req) > 1 ||
			((scope == "single" || len(req) != 0) && strings.TrimSpace(req["source_id"]) == "") {
			writeOperationError(w, "subscription", errors.New("Укажите подписку для обновления"), nil)
			return
		}
		nodes, warnings, err := mgr.RefreshSubscription(sourceContext(r), req["source_id"])
		if err != nil {
			writeOperationError(w, "subscription", err, map[string]any{"warnings": warnings})
			return
		}
		if r.URL.Query().Get("compact") == "1" {
			writeJSON(w, 200, map[string]int{"count": len(nodes)})
			return
		}
		if mgr.IsAndroid() {
			writeJSON(w, http.StatusOK, map[string]any{"nodes": compactServerRows(nodes), "warnings": warnings})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes, "warnings": warnings})
	})
}
