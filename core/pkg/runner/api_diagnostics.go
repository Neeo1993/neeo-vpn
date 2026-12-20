package runner

import (
	"io"
	"net/http"
	"strconv"
	"time"
)

func registerDiagnosticsAPI(mux *http.ServeMux, mgr *Manager) {
	mux.HandleFunc("/api/logs", func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query(); q.Has("since") {
			seq, _ := strconv.ParseUint(q.Get("since"), 10, 64)
			writeJSON(w, 200, mgr.orch.Logs().Since(q.Get("cursor"), seq))
			return
		}
		writeJSON(w, http.StatusOK, mgr.Logs())
	})

	mux.HandleFunc("/api/logs/clear", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		mgr.ClearLogs()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/antidpi/report", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", 405)
			return
		}
		if mgr.dpi == nil {
			http.NotFound(w, r)
			return
		}
		if r.URL.RawQuery != "" || r.ContentLength != 0 {
			http.Error(w, "invalid", 400)
			return
		}
		mgr.mu.Lock()
		days := mgr.cfg.LogRetentionDays
		mgr.mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Disposition", `attachment; filename="neeo-antidpi.json"`)
		writeJSON(w, 200, mgr.dpi.LogReport(AppVersion, days))
	})

	mux.HandleFunc("/api/debug-report", func(w http.ResponseWriter, r *http.Request) {
		report := mgr.DebugReport()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="neeo-vpn-debug.txt"`)
		_, _ = w.Write([]byte(report))
	})

	mux.HandleFunc("/api/connections", func(w http.ResponseWriter, r *http.Request) {
		mgr.mu.Lock()
		addr := mgr.cfg.ClashAPIAddr
		mgr.mu.Unlock()
		if addr == "" || !isLoopbackHost(addr) {
			writeJSON(w, http.StatusOK, map[string]any{"connections": []any{}, "downloadTotal": 0, "uploadTotal": 0})
			return
		}
		client := &http.Client{Timeout: 1500 * time.Millisecond}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://"+addr+"/connections", nil)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"connections": []any{}, "downloadTotal": 0, "uploadTotal": 0})
			return
		}
		if secret := mgr.ClashAPISecret(); secret != "" {
			req.Header.Set("Authorization", "Bearer "+secret)
		}
		resp, err := client.Do(req)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"connections": []any{}, "downloadTotal": 0, "uploadTotal": 0})
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 4<<20))
	})
}
