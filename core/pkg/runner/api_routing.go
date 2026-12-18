package runner

import (
	"context"
	"encoding/json"
	"net/http"
)

func registerRoutingAPI(mux *http.ServeMux, mgr *Manager) {
	mux.HandleFunc("/api/configs/inspect", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		writeJSON(w, http.StatusOK, mgr.InspectConfByID(id))
	})

	mux.HandleFunc("/api/configs/add", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Name   string `json:"name"`
			Source string `json:"source"`
			Raw    string `json:"raw"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		prof, insp, err := mgr.AddConfigProfile(sourceContext(r), req.Name, req.Source, req.Raw)
		if err != nil {
			writeRouteError(w, err, nil)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"profile": prof, "conf": insp})
	})

	mux.HandleFunc("/api/configs/select", func(w http.ResponseWriter, r *http.Request) {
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
		st, err := mgr.SelectConfigProfile(context.WithoutCancel(sourceContext(r)), req.ID)
		if err != nil {
			writeRouteError(w, err, map[string]any{"status": st})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": st, "conf": mgr.InspectConfByID(req.ID)})
	})

	mux.HandleFunc("/api/configs/update", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var prof ConfigProfile
		if err := json.NewDecoder(r.Body).Decode(&prof); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		insp, err := mgr.UpdateConfigProfile(sourceContext(r), prof)
		if err != nil {
			writeRouteError(w, err, nil)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "conf": insp})
	})

	mux.HandleFunc("/api/configs/refresh", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		insp, err := mgr.RefreshConfigProfile(sourceContext(r), req.ID)
		if err != nil {
			writeRouteError(w, err, map[string]any{"conf": insp})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"conf": insp})
	})

	mux.HandleFunc("/api/configs/decision", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ ID, Action, Token string }
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&req) != nil || req.ID == "" || req.Token == "" {
			http.Error(w, "invalid decision", http.StatusBadRequest)
			return
		}
		insp, err := mgr.changeRoutes(sourceContext(r), routeEdit{id: req.ID, decision: req.Action, token: req.Token})
		if err != nil {
			writeRouteError(w, err, nil)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"conf": insp})
	})
	mux.HandleFunc("/api/modules", func(w http.ResponseWriter, r *http.Request) {
		var modules []ModuleEntry
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&modules) != nil || modules == nil {
			http.Error(w, "invalid modules", http.StatusBadRequest)
			return
		}
		insp, err := mgr.changeRoutes(sourceContext(r), routeEdit{modules: &modules})
		if err != nil {
			writeRouteError(w, err, nil)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"conf": insp})
	})

	mux.HandleFunc("/api/configs/delete", func(w http.ResponseWriter, r *http.Request) {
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
		if err := mgr.DeleteConfigProfile(req.ID); err != nil {
			body := map[string]any{"error": err.Error()}
			if issue := diagnose(err, "configuration"); issue != nil {
				body["problem"] = issue
			}
			writeJSON(w, http.StatusInternalServerError, body)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/geo/refresh", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var sources *geoSources
		if r.ContentLength != 0 {
			if err := json.NewDecoder(r.Body).Decode(&sources); err != nil {
				writeRouteError(w, err, nil)
				return
			}
		}
		insp, err := mgr.changeRoutes(sourceContext(r), routeEdit{geo: true, addresses: sources})
		if err != nil {
			writeRouteError(w, err, nil)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"warnings": insp.Warnings, "conf": insp})
	})

	mux.HandleFunc("/api/geo/migration-080", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var req struct {
			Action string `json:"action"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "неверный запрос"})
			return
		}
		switch req.Action {
		case "dismiss":
			if err := mgr.DismissGeoMigration080(); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		case "apply":
			insp, err := mgr.ApplyGeoMigration080(sourceContext(r))
			if err != nil {
				writeRouteError(w, err, map[string]any{"conf": insp})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "warnings": insp.Warnings, "conf": insp})
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "неизвестное действие"})
		}
	})

	mux.HandleFunc("/api/conf", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, mgr.InspectConf())
	})

	mux.HandleFunc("/api/conf/refresh", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		insp, err := mgr.RefreshConfAndResources(sourceContext(r))
		if err != nil {
			writeRouteError(w, err, map[string]any{"conf": insp})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"conf": insp})
	})

	mux.HandleFunc("/api/conf/raw", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Raw string `json:"raw"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		insp, err := mgr.saveRawConf(sourceContext(r), req.Raw)
		if err != nil {
			writeRouteError(w, err, nil)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"conf": insp})
	})
}
