package runner

import (
	"net/http"
)

func registerUpdatesAPI(mux *http.ServeMux, mgr *Manager) {
	mux.HandleFunc("/api/updates/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		info := mgr.CheckForUpdates(r.Context())
		body := map[string]any{"update": info}
		addUpdateProblem(body, info)
		writeJSON(w, http.StatusOK, body)
	})

	mux.HandleFunc("/api/updates/apply", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := mgr.ApplyUpdate(r.Context()); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "problem": diagnose(err, "update"), "update": mgr.GetUpdateInfo()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restarting": true})
	})
}
