package runner

import (
	"context"
	"encoding/json"
	"net/http"
)

func registerConnectionAPI(mux *http.ServeMux, mgr *Manager) {
	mux.HandleFunc("/api/nodes/select", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		st, err := mgr.SelectNode(context.WithoutCancel(sourceContext(r)), req.ID)
		if err != nil {
			writeOperationError(w, "connection", err, map[string]any{"status": st})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": st})
	})

	mux.HandleFunc("/api/routing-mode", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Mode string `json:"mode"` // proxy, config, direct
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		st, err := mgr.SetRoutingMode(context.WithoutCancel(sourceContext(r)), req.Mode)
		if err != nil {
			writeOperationError(w, "connection", err, map[string]any{"status": st})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": req.Mode, "status": st})
	})

	mux.HandleFunc("/api/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		st, err := mgr.Start(context.WithoutCancel(sourceContext(r)))
		if err != nil {
			writeOperationError(w, "connection", err, map[string]any{"status": st})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": st})
	})

	mux.HandleFunc("/api/auto-connect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		started, err := mgr.AutoConnectIfEnabled(context.Background())
		st, _, _ := mgr.Status()
		if err != nil {
			body := map[string]any{"started": started, "error": err.Error(), "status": st}
			if p := diagnose(err, "connection"); p != nil {
				body["problem"] = p
			}
			writeJSON(w, http.StatusBadRequest, body)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"started": started, "status": st})
	})

	mux.HandleFunc("/api/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		st, err := mgr.Stop()
		if err != nil {
			body := map[string]any{"error": err.Error(), "status": st}
			if p := diagnose(err, "connection"); p != nil {
				body["problem"] = p
			}
			writeJSON(w, http.StatusInternalServerError, body)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": st})
	})
}
