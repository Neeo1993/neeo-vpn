package runner

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

func registerSettingsAPI(mux *http.ServeMux, mgr *Manager) {
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var patch settingsPatch
		body, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			writeJSON(w, 400, map[string]string{"error": readErr.Error()})
			return
		}
		if err := json.Unmarshal(body, &patch); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		confirmed := r.Header.Get("X-Neeo-Confirm-Disconnect")
		if err := mgr.saveConfig(sourceContext(r), UserConfig{}, &confirmed, &patch); err == errConfirmDisconnect {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "confirm_node_id": confirmed})
			return
		} else if err != nil {
			writeRouteError(w, err, nil)
			return
		}
		result := map[string]any{"ok": true}
		if edit := patch.SourceEdit; edit != nil && isSubscriptionURL(strings.TrimSpace(edit.Add)) {
			result["source_id"] = subscriptionSourceID(edit.Add)
		}
		writeJSON(w, http.StatusOK, result)
	})

	mux.HandleFunc("/api/collapsed-groups", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Groups []string `json:"groups"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := mgr.SetCollapsedGroups(req.Groups); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/open-url", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			URL string `json:"url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		u := strings.TrimSpace(req.URL)
		if !isAllowedExternalURL(u) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "недопустимый URL"})
			return
		}
		mgr.OpenExternalURL(u)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/android/apps", func(w http.ResponseWriter, r *http.Request) {
		apps, err := mgr.ListAndroidApps()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"apps": apps})
	})

	mux.HandleFunc("/api/android/battery-optimization", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ok := mgr.RequestAndroidBatteryUnrestricted()
		writeJSON(w, http.StatusOK, map[string]any{"ok": ok, "battery_unrestricted": mgr.IsAndroidBatteryUnrestricted()})
	})
}
