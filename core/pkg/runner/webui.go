package runner

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/pinger"
)

//go:embed logo_mark.png
var embeddedLogoMarkPNG []byte

// ServeOptions configures authentication and origin/host checks for the local UI HTTP server.
type ServeOptions struct {
	AuthToken    string
	ExpectedHost string
	ExactHost    bool
}

// GenerateSessionToken returns a cryptographically random 256-bit hex session token.
func GenerateSessionToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func isLoopbackHost(hostPort string) bool {
	host := hostPort
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

const maxTextBytes = 8 << 20

// Apply the same body limit to the desktop proxy and core, including
// chunked bodies. Never forward a truncated prefix, even if it is valid JSON.
func apiAuthMiddleware(next http.Handler, opts ServeOptions) http.Handler {
	target := next
	next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/") {
			limit := int64(maxTextBytes)
			switch r.URL.Path {
			case "/api/configs/add", "/api/configs/update", "/api/conf/raw":
				limit *= 2
			}
			if r.ContentLength > limit {
				tooLarge(w)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			if r.ContentLength < 0 || len(r.TransferEncoding) > 0 {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					var size *http.MaxBytesError
					if errors.As(err, &size) {
						tooLarge(w)
					} else {
						writeJSON(w, 400, map[string]string{"error": err.Error()})
					}
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				r.ContentLength = int64(len(body))
				r.TransferEncoding = nil
			}
		}
		target.ServeHTTP(w, r)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		if isAPI {
			w.Header().Set("Cache-Control", "no-store")
		}
		if opts.AuthToken == "" {
			next.ServeHTTP(w, r)
			return
		}
		if opts.ExpectedHost != "" && r.Host != opts.ExpectedHost && (opts.ExactHost || !isLoopbackHost(r.Host)) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden host"})
			return
		}
		if isAPI {
			if origin := r.Header.Get("Origin"); origin != "" {
				expectedOrigin := "http://" + r.Host
				if origin != expectedOrigin {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
					return
				}
			}
			tok := r.Header.Get("X-Neeo-Token")
			if len(tok) != len(opts.AuthToken) || subtle.ConstantTimeCompare([]byte(tok), []byte(opts.AuthToken)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			if r.Method == http.MethodPost && (r.ContentLength > 0 || len(r.TransferEncoding) > 0) {
				ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
				if !strings.HasPrefix(ct, "application/json") {
					writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "expected application/json"})
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ServeWebUI listens on a loopback addr and serves the desktop/local UI API with a random session token.
func ServeWebUI(ctx context.Context, mgr *Manager, addr string, openBrowser bool) error {
	if !isLoopbackHost(addr) {
		return fmt.Errorf("refusing to bind UI API to non-loopback address %q", addr)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	token := GenerateSessionToken()
	actualAddr := ln.Addr().String()
	if openBrowser {
		go func() {
			time.Sleep(350 * time.Millisecond)
			tryOpenBrowser("http://" + actualAddr + "/?token=" + token)
		}()
	} else {
		log.Printf("[neeo] UI URL: http://%s/?token=%s", actualAddr, token)
	}
	return ServeOnListenerWithOptions(ctx, mgr, ln, ServeOptions{
		AuthToken:    token,
		ExpectedHost: actualAddr,
	})
}

// ServeOnListener attaches the Neeo VPN local HTTP API to an existing listener (e.g. Named Pipe).
func ServeOnListener(ctx context.Context, mgr *Manager, ln net.Listener) error {
	return ServeOnListenerWithOptions(ctx, mgr, ln, ServeOptions{})
}

func uiPage(android bool) http.HandlerFunc {
	page := desktopAppHTML
	if android {
		page = strings.Replace(page, "<html ", "<html data-android ", 1)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if android {
			if r.Method != http.MethodGet || r.URL.RequestURI() != "/" {
				http.NotFound(w, r)
				return
			}
			// The UI contains inline styles and event handlers. No frames, external
			// scripts, forms or connections outside the current core are needed.
			w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Referrer-Policy", "no-referrer")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, page)
	}
}

// ServeOnListenerWithOptions attaches the Neeo VPN local HTTP API with optional token/host enforcement.
func ServeOnListenerWithOptions(ctx context.Context, mgr *Manager, ln net.Listener, opts ServeOptions) error {
	srv := &http.Server{
		Handler:           uiHandler(mgr, opts),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("[neeo] UI API listening on http://%s", ln.Addr().String())
	err := srv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func uiHandler(mgr *Manager, opts ServeOptions) http.Handler {
	mux := http.NewServeMux()
	android := mgr.IsAndroid()
	if android {
		opts.ExactHost = true
	}
	mux.HandleFunc("/", uiPage(android))

	mux.HandleFunc("/assets/logo-mark.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(embeddedLogoMarkPNG)
	})

	mux.HandleFunc("/api/tray", mgr.serveTray)
	mux.HandleFunc("/api/live", mgr.serveLive)
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query(); q.Get("compact") == "1" {
			mgr.serveState(w, q)
			return
		}
		st, warnings, lastRefresh := mgr.Status()
		cfg, nodes := mgr.uiSnapshot()
		plat := runtime.GOOS
		if mgr.IsAndroid() {
			plat = "android"
		}
		resp := map[string]any{
			"version":              AppVersion,
			"platform":             plat,
			"battery_unrestricted": mgr.IsAndroidBatteryUnrestricted(),
			"update":               mgr.GetUpdateInfo(),
			"status":               st,
			"warnings":             warnings,
			"last_refresh":         lastRefresh,
			"config":               cfg,
			"nodes":                nodes,
			"conf":                 mgr.inspectConf(cfg, ""),
			"data_dir":             mgr.DataDir(),
		}
		writeJSON(w, http.StatusOK, resp)
	})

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
			writeRouteError(w, err, map[string]any{"status": st})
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
			writeRouteError(w, err, map[string]any{"status": st})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": req.Mode, "status": st})
	})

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
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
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
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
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

	mux.HandleFunc("/api/refresh-nodes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			SourceID string `json:"source_id"`
		}
		if r.ContentLength != 0 {
			_ = json.NewDecoder(r.Body).Decode(&req)
		}
		nodes, warnings, err := mgr.RefreshSubscription(sourceContext(r), req.SourceID)
		if err != nil {
			writeRouteError(w, err, map[string]any{"warnings": warnings})
			return
		}
		if r.URL.Query().Get("compact") == "1" {
			writeJSON(w, 200, map[string]int{"count": len(nodes)})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes, "warnings": warnings})
	})

	mux.HandleFunc("/api/updates/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		info := mgr.CheckForUpdates(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{"update": info})
	})

	mux.HandleFunc("/api/updates/apply", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := mgr.ApplyUpdate(r.Context()); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "update": mgr.GetUpdateInfo()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restarting": true})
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

	mux.HandleFunc("/api/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		st, err := mgr.Start(context.WithoutCancel(sourceContext(r)))
		if err != nil {
			writeRouteError(w, err, map[string]any{"status": st})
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
			writeJSON(w, http.StatusBadRequest, map[string]any{"started": started, "error": err.Error(), "status": st})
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
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "status": st})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": st})
	})

	return apiAuthMiddleware(mux, opts)
}

func tooLarge(w http.ResponseWriter) {
	writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "Превышен допустимый размер данных. Уменьшите размер запроса или текста профиля (до 8 МиБ)."})
}

func writeRouteError(w http.ResponseWriter, err error, body map[string]any) {
	if errors.Is(err, errProfileSize) {
		tooLarge(w)
		return
	}
	if body == nil {
		body = map[string]any{}
	}
	var consent *sourceConsent
	code := http.StatusBadRequest
	body["error"] = err.Error()
	if errors.As(err, &consent) {
		code = http.StatusConflict
		body["http_consent"] = consent
		body["error"] = consent.Error()
	} else if errors.Is(err, errChooseFinal) {
		code = http.StatusConflict
		body["choose_final"] = true
	}
	writeJSON(w, code, body)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func tryOpenBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

const desktopAppHTML = `<!doctype html>
<html lang="ru" data-theme="light">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
<title>Neeo VPN</title>
<style>
  /*
   * Design system: neutral graphite ramp, single cobalt brand accent, 4px spacing scale,
   * nested corner radii, 16px Lucide-style line icons, sentence-case typography, tabular numbers.
   */
  :root, [data-theme="light"] {
    --bg: #fafafa;
    --sidebar: #f4f4f5;
    --surface: #ffffff;
    --raised: #f4f4f5;
    --input-bg: #ffffff;
    --table-head: #fafafa;
    --border: rgba(23, 23, 23, 0.08);
    --border-strong: rgba(23, 23, 23, 0.16);
    --text: #171717;
    --text-2: #525252;
    --muted: #68686e;
    --accent: #2563eb;
    --accent-hover: #1d4ed8;
    --accent-soft: rgba(37, 99, 235, 0.08);
    --accent-border: rgba(37, 99, 235, 0.28);
    --accent-ink: #1d4ed8;
    --btn-primary-bg: #171717;
    --btn-primary-hover: #262626;
    --btn-primary-text: #ffffff;
    --ok: #16a34a;
    --ok-soft: rgba(22, 163, 74, 0.09);
    --ok-ink: #15803d;
    --warn: #d97706;
    --warn-soft: rgba(217, 119, 6, 0.10);
    --warn-ink: #b45309;
    --err: #dc2626;
    --err-soft: rgba(220, 38, 38, 0.09);
    --err-ink: #b91c1c;
    --hover: rgba(23, 23, 23, 0.035);
    --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.05);
    --shadow-md: 0 8px 24px rgba(0, 0, 0, 0.08);
    --scrim: rgba(15, 23, 42, 0.36);
  }

  [data-theme="dark"] {
    --bg: #141415;
    --sidebar: #0f0f10;
    --surface: #19191b;
    --raised: #232325;
    --input-bg: #141415;
    --table-head: #19191b;
    --border: rgba(237, 237, 237, 0.08);
    --border-strong: rgba(237, 237, 237, 0.16);
    --text: #ededed;
    --text-2: #a1a1a6;
    --muted: #a1a1aa;
    --accent: #3b82f6;
    --accent-hover: #1d4ed8;
    --accent-soft: rgba(59, 130, 246, 0.14);
    --accent-border: rgba(96, 165, 250, 0.32);
    --accent-ink: #93c5fd;
    --btn-primary-bg: #ededed;
    --btn-primary-hover: #ffffff;
    --btn-primary-text: #141415;
    --ok: #4cc38a;
    --ok-soft: rgba(76, 195, 138, 0.14);
    --ok-ink: #6ee7b7;
    --warn: #f59e0b;
    --warn-soft: rgba(245, 158, 11, 0.14);
    --warn-ink: #fcd34d;
    --err: #e5484d;
    --err-soft: rgba(229, 72, 77, 0.15);
    --err-ink: #fca5a5;
    --hover: rgba(255, 255, 255, 0.035);
    --shadow-sm: none;
    --shadow-md: 0 12px 32px rgba(0, 0, 0, 0.45);
    --scrim: rgba(0, 0, 0, 0.62);
  }

  *, *::before, *::after { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0; height: 100%; overflow: hidden;
    background: var(--bg); color: var(--text);
    font-family: "Segoe UI Variable Text", "Segoe UI", -apple-system, BlinkMacSystemFont, "Inter", sans-serif;
    font-size: 14px; line-height: 1.45;
    -webkit-font-smoothing: antialiased;
    user-select: none;
  }
  input, textarea, select, code, .selectable { user-select: text; }

  :focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }

  .mono {
    font-family: "Cascadia Code", "JetBrains Mono", ui-monospace, Consolas, monospace;
    font-variant-numeric: tabular-nums;
  }
  .num { font-variant-numeric: tabular-nums; }

  /* Icons: uniform 16px Lucide stroke */
  .ic {
    width: 16px; height: 16px; flex: 0 0 16px;
    stroke: currentColor; fill: none;
    stroke-width: 1.5; stroke-linecap: round; stroke-linejoin: round;
    display: inline-block; vertical-align: middle;
  }
  .ic-lg { width: 20px; height: 20px; flex: 0 0 20px; }

  /* Shell */
  .app { display: grid; grid-template-columns: 240px 1fr; height: 100vh; }

  /* Sidebar */
  .sidebar {
    background: var(--sidebar);
    border-right: 1px solid var(--border);
    display: flex; flex-direction: column;
    padding: 16px 12px;
  }
  .brand {
    display: flex; align-items: center; gap: 12px;
    padding: 4px 8px 20px;
  }
  .brand img { width: 32px; height: 32px; border-radius: 8px; object-fit: contain; }
  .brand-name { font-size: 15px; font-weight: 600; color: var(--text); line-height: 1.2; }
  .brand-meta { font-size: 12px; color: var(--muted); margin-top: 2px; }

  .sidebar-support {
    display: flex; align-items: center; gap: 8px;
    height: 32px; padding: 0 10px; margin: 0 0 2px;
    border-radius: 8px; width: 100%; text-align: left;
    background: transparent; border: 1px solid transparent;
    color: var(--text-2); font-family: inherit; font-size: 12.5px; font-weight: 500;
    cursor: pointer;
    transition: background-color 140ms ease, color 140ms ease, border-color 140ms ease;
  }
  .sidebar-support:hover { background: var(--hover); color: var(--text); border-color: var(--border); }
  .sidebar-support .ic { color: var(--muted); }
  .sidebar-support:hover .ic { color: var(--accent); }

  .sidebar-meta {
    display: flex; align-items: center; justify-content: space-between; gap: 6px;
    padding: 8px 10px 10px;
    font-size: 11px; color: var(--muted);
  }
  .sidebar-meta-links { display: flex; align-items: center; gap: 8px; }
  .meta-link {
    background: none; border: none; padding: 0; margin: 0;
    font-family: inherit; font-size: 11px; color: var(--text-2);
    cursor: pointer; text-decoration: none;
    transition: color 140ms ease;
  }
  .meta-link:hover { color: var(--accent); text-decoration: underline; }
  .about-head { display: flex; align-items: center; gap: 14px; padding-bottom: 12px; border-bottom: 1px solid var(--border); }
  .about-head img { width: 44px; height: 44px; border-radius: 10px; border: 1px solid var(--border); background: #fff; }
  .about-kv { display: flex; flex-direction: column; gap: 10px; }
  .about-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; font-size: 13px; }
  .about-k { color: var(--text-2); }
  .about-v { color: var(--text); font-weight: 500; text-align: right; }

  .nav { display: flex; flex-direction: column; gap: 4px; flex: 1; }
  .nav-item {
    display: flex; align-items: center; gap: 10px;
    height: 36px; padding: 0 10px; border-radius: 8px;
    color: var(--text-2); background: transparent;
    border: 1px solid transparent; cursor: pointer;
    font-size: 14px; font-weight: 400; width: 100%; text-align: left;
    transition: background-color 140ms cubic-bezier(0.22, 1, 0.36, 1),
                color 140ms cubic-bezier(0.22, 1, 0.36, 1),
                border-color 140ms cubic-bezier(0.22, 1, 0.36, 1);
  }
  .nav-item .ic { color: var(--muted); }
  .nav-item:hover { background: var(--hover); color: var(--text); }
  .nav-item.active {
    background: var(--surface); color: var(--text); font-weight: 500;
    border-color: var(--border); box-shadow: var(--shadow-sm);
  }
  .nav-item.active .ic { color: var(--text); }
  .nav-count {
    margin-left: auto; font-size: 12px; color: var(--muted);
    font-family: "Cascadia Code", ui-monospace, Consolas, monospace;
    font-variant-numeric: tabular-nums;
  }

  .sidebar-foot {
    border-top: 1px solid var(--border);
    padding: 12px 8px 4px;
    display: flex; flex-direction: column; gap: 4px;
  }
  .live-row { display: flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 500; }
  .status-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--muted); flex-shrink: 0; }
  .status-dot.on { background: var(--ok); }
  .status-dot.busy { background: var(--warn); }
  .status-dot.err { background: var(--err); }
  .foot-sub {
    font-size: 12px; color: var(--muted);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }

  /* Main content */
  .main { min-width: 0; display: flex; flex-direction: column; height: 100vh; overflow: hidden; background: var(--bg); }
  .view {
    display: none; flex: 1; overflow-y: auto;
    padding: 24px 32px 32px;
    flex-direction: column; gap: 20px;
  }
  .view.active { display: flex; }
  .view-inner { min-width: 0; margin-inline: auto; max-width: 1120px; width: 100%; display: flex; flex-direction: column; gap: 20px; flex: 1; }

  .page-head {
    display: flex; align-items: center; justify-content: space-between;
    gap: 16px; min-height: 40px; flex-wrap: wrap;
  }
  .page-title { font-size: 22px; font-weight: 500; color: var(--text); margin: 0; line-height: 1.25; }
  .page-sub { font-size: 13px; color: var(--muted); margin-top: 4px; }

  /* Breadcrumb / Back header for Detail Screen */
  .detail-head {
    display: flex; align-items: center; justify-content: space-between;
    gap: 12px; padding-bottom: 16px; border-bottom: 1px solid var(--border); flex-wrap: wrap;
  }
  .back-btn {
    display: inline-flex; align-items: center; gap: 6px;
    height: 32px; padding: 0 10px; border-radius: 8px;
    background: transparent; border: 1px solid var(--border-strong);
    color: var(--text-2); font-size: 13px; font-weight: 500; cursor: pointer;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .back-btn:hover { background: var(--raised); color: var(--text); }

  /* Cards & Surfaces */
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px; padding: 20px;
    box-shadow: var(--shadow-sm);
  }
  .card-head {
    display: flex; align-items: center; justify-content: space-between;
    gap: 12px; margin-bottom: 16px; flex-wrap: wrap;
  }
  .card-title { font-size: 15px; font-weight: 500; color: var(--text); margin: 0; }
  .card-hint { font-size: 13px; color: var(--muted); }

  /* Connection Panel (The single bright moment on Home) */
  .connection-card { background:var(--surface); border:1px solid var(--border); border-radius:14px; box-shadow:var(--shadow-sm); }
  .conn-panel {
    display: flex; align-items: center; justify-content: space-between;
    gap:16px; padding:20px;
  }
  .conn-left { display:flex; flex:1; align-items:center; gap:14px; min-width:0; }
  .conn-left > div:last-child { min-width:0; }
  .conn-title, #homeEditConfLink { max-width:100%; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  #homeEditConfLink { font-size:12px; text-align:left; }
  .conn-ring {
    width: 48px; height: 48px; border-radius: 12px;
    display: flex; align-items: center; justify-content: center;
    background: var(--raised); border: 1px solid var(--border);
    color: var(--muted); flex-shrink: 0;
    transition: background-color 160ms ease, color 160ms ease, border-color 160ms ease;
  }
  .conn-ring.on { background: var(--ok-soft); border-color: rgba(22, 163, 74, 0.25); color: var(--ok); }
  .conn-ring.busy { background: var(--warn-soft); border-color: rgba(217, 119, 6, 0.25); color: var(--warn); }
  .conn-ring.err { background: var(--err-soft); border-color: rgba(220, 38, 38, 0.25); color: var(--err); }
  .conn-title { font-size: 18px; font-weight: 500; color: var(--text); line-height: 1.25; }
  .conn-sub { font-size: 13px; color: var(--muted); margin-top: 4px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

  .conn-action {
    height: 40px; padding: 0 20px; border-radius: 8px;
    font-size: 14px; font-weight: 500; cursor: pointer;
    display: inline-flex; align-items: center; gap: 8px;
    border: 1px solid transparent;
    background: var(--accent); color: #ffffff;
    transition: background-color 140ms cubic-bezier(0.22, 1, 0.36, 1), transform 100ms ease;
  }
  .conn-action:hover { background: var(--accent-hover); }
  .conn-action:active { transform: scale(0.98); }
  .conn-action.on { background: var(--surface); color: var(--err-ink); border-color: var(--border-strong); }
  .conn-action.on:hover { background: var(--err-soft); border-color: rgba(220, 38, 38, 0.3); }
  .conn-action:disabled { opacity: 0.55; cursor: default; transform: none; }

  [hidden] { display:none !important; }
  .stats-row { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); padding:12px 0; border-top:1px solid var(--border); }
  .stat-card { text-align:center; }
  .stat-card + .stat-card { border-left:1px solid var(--border); }
  .stat-label { font-size:12px; color:var(--muted); }
  .stat-val { font-size:16px; font-weight:500; margin-top:2px; font-variant-numeric:tabular-nums; }
  .home-controls { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:16px; }
  .home-controls select { height:40px; font-size:14px; }
  .server-head { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:8px; margin-bottom:12px; }
  .server-head h2 { display:flex; align-items:center; gap:8px; }

  /* Underline / clean horizontal tabs */
  .tabs {
    display: flex; align-items: center; gap: 4px;
    border-bottom: 1px solid var(--border);
  }
  .tab-btn {
    height: 36px; padding: 0 14px; background: transparent;
    border: none; border-bottom: 2px solid transparent;
    color: var(--muted); font-size: 13px; font-weight: 500;
    cursor: pointer; display: inline-flex; align-items: center; gap: 8px;
    margin-bottom: -1px;
    transition: color 140ms ease, border-color 140ms ease;
  }
  .tab-btn:hover { color: var(--text); }
  .tab-btn.active { color: var(--text); border-bottom-color: var(--accent); }
  .tab-count { font-size: 12px; color: var(--muted); font-family: "Cascadia Code", ui-monospace, Consolas, monospace; font-variant-numeric: tabular-nums; }

  /* Buttons */
  .row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .btn {
    height: 34px; padding: 0 14px; border-radius: 8px;
    font-size: 13px; font-weight: 500; cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    border: 1px solid transparent;
    background: var(--btn-primary-bg); color: var(--btn-primary-text);
    text-decoration: none;
    transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease, transform 100ms ease;
  }
  .btn:hover { background: var(--btn-primary-hover); }
  .btn:active { transform: scale(0.98); }
  .btn:disabled { opacity: 0.45; cursor: default; transform: none; }
  .btn.accent { background: var(--accent); color: #ffffff; }
  [data-theme="dark"] .btn.accent, [data-theme="dark"] .conn-action:not(.on) { background:#2563eb; }
  .btn.accent:hover { background: var(--accent-hover); }
  .btn.sec { background: var(--surface); border-color: var(--border-strong); color: var(--text); }
  .btn.sec:hover { background: var(--raised); }
  .btn.ghost { background: transparent; color: var(--text-2); }
  .btn.ghost:hover { background: var(--hover); color: var(--text); }
  .btn.danger { background: transparent; border-color: var(--border-strong); color: var(--err-ink); }
  .btn.danger:hover { background: var(--err-soft); border-color: rgba(220, 38, 38, 0.3); }
  .btn.sm { height: 28px; padding: 0 10px; font-size: 12px; border-radius: 6px; }
  .btn.icon-only { width: 28px; padding: 0; }

  /* Inputs */
  .field { display: flex; flex-direction: column; gap: 6px; }
  .field label { font-size: 12px; color: var(--text-2); font-weight: 500; margin: 0; }
  input[type=text], input[type=number], input[type=search], textarea, select {
    width: 100%; height: 34px; padding: 0 10px;
    background: var(--input-bg); color: var(--text);
    border: 1px solid var(--border-strong); border-radius: 8px;
    font-family: inherit; font-size: 13px; outline: none;
    transition: border-color 140ms ease;
  }
  select {
    appearance: none; -webkit-appearance: none;
    padding: 0 32px 0 12px; cursor: pointer;
    background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='14' height='14' viewBox='0 0 24 24' fill='none' stroke='%2352525b' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpolyline points='6 9 12 15 18 9'/%3E%3C/svg%3E");
    background-repeat: no-repeat;
    background-position: right 10px center;
    background-size: 14px 14px;
  }
  [data-theme="dark"] select {
    background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='14' height='14' viewBox='0 0 24 24' fill='none' stroke='%23a1a1a6' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpolyline points='6 9 12 15 18 9'/%3E%3C/svg%3E");
  }
  input:focus, textarea:focus, select:focus { border-color: var(--accent); }
  textarea {
    height: auto; min-height: 84px; padding: 10px 12px;
    font-family: "Cascadia Code", "JetBrains Mono", ui-monospace, Consolas, monospace;
    font-size: 12px; line-height: 1.5; resize: vertical;
  }
  .check-row {
    display: inline-flex; align-items: center; gap: 8px;
    font-size: 13px; color: var(--text); cursor: pointer;
  }
  .check-row input[type=checkbox] { width: 15px; height: 15px; accent-color: var(--accent); margin: 0; cursor: pointer; }

  /* Quiet status tags */
  .tag {
    display: inline-flex; align-items: center; gap: 5px;
    height: 22px; padding: 0 8px; border-radius: 6px;
    font-size: 11px; font-weight: 500;
    background: var(--raised); color: var(--text-2);
    border: 1px solid var(--border); white-space: nowrap;
  }
  .tag.proxy { background: var(--accent-soft); color: var(--accent-ink); border-color: var(--accent-border); }
  .tag.direct { background: var(--ok-soft); color: var(--ok-ink); border-color: rgba(22, 163, 74, 0.24); }
  .tag.reject, .tag.err { background: var(--err-soft); color: var(--err-ink); border-color: rgba(220, 38, 38, 0.24); }
  .tag.warn { background: var(--warn-soft); color: var(--warn-ink); border-color: rgba(217, 119, 6, 0.24); }

  /* Clean list rows & grouped servers */
  .node-groups { display: flex; flex-direction: column; gap: 12px; }
  .node-group {
    border: 1px solid var(--border); border-radius: 10px;
    overflow: hidden; background: var(--surface);
  }
  .node-group-head {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    padding: 2px 8px 2px 14px; background: var(--raised);
    border-bottom: 1px solid var(--border);
    user-select:none;
  }
  .node-group-title:hover { color:var(--text); }
  .node-group-title {
    display: flex; align-items: center; gap: 8px; min-width: 0;
    font-size: 12.5px; font-weight: 600; color: var(--text-2);
  }
  .node-group-name { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .node-group-chev {
    width: 14px; height: 14px; flex: 0 0 14px; color: var(--muted);
    transition: transform 160ms ease;
  }
  .node-group.collapsed .node-group-chev { transform: rotate(-90deg); }
  .node-group.collapsed .node-group-head { border-bottom-color: transparent; }
  .node-group.collapsed .list { display: none; }
  .node-group .list { border: none; border-radius: 0; }
  .node-ping-btn {
    width:36px; height:36px; flex-shrink:0; padding:0; border-radius:8px;
    border: 1px solid transparent; background: transparent;
    color: var(--muted); cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center;
    transition: background-color 140ms ease, color 140ms ease, border-color 140ms ease;
  }
  .node-ping-btn:hover { background: var(--raised); border-color: var(--border); color: var(--text); }
  .node-ping-btn:disabled { opacity: 0.4; cursor: default; }

  .list { display: flex; flex-direction: column; border: 1px solid var(--border); border-radius: 10px; overflow: hidden; background: var(--surface); }
  .list-row {
    display: flex; align-items: center; gap: 12px;
    min-height: 52px; padding: 10px 16px;
    border-bottom: 1px solid var(--border);
    transition: background-color 140ms ease;
  }
  .list-row:last-child { border-bottom: none; }
  .list-row.clickable { cursor: pointer; }
  .list-row.clickable:hover { background: var(--hover); }
  .list-row.selected { background: var(--accent-soft); }
  .list-main { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 2px; }
  .list-title { font-size: 14px; font-weight: 500; color: var(--text); display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .list-meta { font-size: 12px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

  .radio-dot {
    width: 16px; height: 16px; border-radius: 50%; flex-shrink: 0;
    border: 1.5px solid var(--border-strong); display: flex; align-items: center; justify-content: center;
  }
  .radio-dot.on { border-color: var(--accent); }
  .radio-dot.on::after { content: ""; width: 8px; height: 8px; border-radius: 50%; background: var(--accent); }

  /* Filter chips (quiet) */
  .filter-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .f-chip {
    height: 28px; padding: 0 10px; border-radius: 6px;
    background: var(--surface); border: 1px solid var(--border-strong);
    color: var(--text-2); font-size: 12px; font-weight: 500; cursor: pointer;
    transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease;
  }
  .f-chip:hover { background: var(--raised); color: var(--text); }
  .f-chip.active { background: var(--accent-soft); border-color: var(--accent-border); color: var(--accent-ink); }

  /* Tables */
  .tbl-wrap {
    flex: 1; min-height: 220px; overflow: auto;
    border: 1px solid var(--border); border-radius: 10px; background: var(--surface);
  }
  table.tbl { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  table.tbl th {
    position: sticky; top: 0; z-index: 1;
    background: var(--table-head); color: var(--muted);
    font-size: 12px; font-weight: 500; text-align: left;
    padding: 8px 12px; border-bottom: 1px solid var(--border);
  }
  table.tbl td {
    padding: 8px 12px; border-bottom: 1px solid var(--border);
    vertical-align: middle; white-space: nowrap; color: var(--text);
  }
  table.tbl td.wrap { white-space: normal; word-break: break-word; }
  table.tbl tr:last-child td { border-bottom: none; }
  table.tbl tbody tr:hover td { background: var(--hover); }

  /* Grid helpers */
  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
  .form-bar {
    display: grid; grid-template-columns: 168px 1fr 124px auto auto; gap: 8px; align-items: center;
    padding: 12px; border-radius: 8px; background: var(--bg); border: 1px solid var(--border);
  }

  .btn.square { width:36px; padding:0; }
  .select-node, .node-group-title {
    flex:1; min-width:0; cursor:pointer; padding:0; border:0; background:none;
    display:flex; align-items:center; min-height:40px; gap:10px; text-align:left; font-family:inherit;
  }
  .select-node { color:var(--text); font-size:14px; }
  .server-row { padding:2px 8px 2px 16px; gap:8px; }
  .server-row:hover { background:var(--hover); }
  .server-row:active, .node-group-title:active, .node-ping-btn:active { background:var(--accent-soft); }
  .server-row .select-node { align-self:stretch; }
  .node-name .list-meta { display:block; font-size:12px; font-weight:400; }
  #sourceModal textarea { font:inherit; user-select:text; }
  .connection-card.first-use .conn-title { white-space:normal; }
  .connection-card.first-use .conn-ring { color:var(--accent-ink); background:var(--accent-soft); border-color:var(--accent-border); }
  .server-row.selected { background:var(--accent-soft); }
  .server-row.selected .node-name { color:var(--accent-ink); font-weight:500; }
  .node-name { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .remove-source:hover, .remove-source:focus-visible { color:var(--err-ink); background:var(--err-soft); }
  #newSource { min-height:88px; resize:vertical; }
  #sourceError { font-size:13px; color:var(--err-ink); overflow-wrap:anywhere; }
  #sourceError:empty { display:none; }
  .refreshing .ic { animation:spin 1s linear infinite; }
  @keyframes spin { to { transform:rotate(360deg); } }

  /* Settings rows */
  .setting-row {
    display: flex; align-items: center; justify-content: space-between; gap: 20px;
    padding: 14px 0; border-bottom: 1px solid var(--border); flex-wrap: wrap;
  }
  .setting-row:first-child { padding-top: 0; }
  .setting-row:last-child { border-bottom: none; padding-bottom: 0; }
  .setting-label { font-size: 14px; font-weight: 500; color: var(--text); }
  .setting-desc { font-size: 12px; color: var(--muted); margin-top: 2px; }

  #view-settings .view-inner { max-width:820px; gap:14px; }
  #view-settings .card { padding-block:16px; }
  .setting-row > select { width:180px; }
  .setting-row > input[type=number] { width:88px; }
  .setting-row > textarea { width:50%; min-height:76px; }
  .setting-label .setting-desc { display:block; font-weight:400; }
  label.setting-row { cursor:pointer; }
  .setting-row > div { min-width:0; overflow-wrap:anywhere; }
  .setting-row .switch {
    appearance:none; -webkit-appearance:none; width:40px; height:24px;
    flex-shrink:0; border:0; background:var(--muted); border-radius:20px;
    padding:3px; margin:0; cursor:pointer;
  }
  .switch::before { content:''; display:block; background:white; border-radius:50%; width:18px; height:18px; transition:transform .16s; }
  .switch:checked { background:var(--accent); }
  .switch:checked::before { transform:translateX(16px); }
  .preferences > summary {
    display:flex; list-style:none; align-items:center; justify-content:space-between;
    font-weight:500; font-size:15px; cursor:pointer; padding:16px 20px; margin:-16px -20px;
  }
  .preferences > summary::-webkit-details-marker { display:none; }
  .preferences > summary::after {
    content:''; width:8px; height:8px; border:solid var(--muted); border-width:0 1.5px 1.5px 0;
    transform:rotate(45deg); margin:0 4px 4px 0;
  }
  .preferences[open] > summary { margin-bottom:0; border-bottom:1px solid var(--border); }
  .preferences[open] > summary::after { transform:rotate(225deg); margin-bottom:-4px; }
  .preferences > .card-head, .preferences > p { margin-top:16px; }
  .actions { display:flex; flex-wrap:wrap; align-items:center; gap:8px; justify-content:flex-end; }
  .preferences .actions { padding-top:14px; }
  .preferences input, .preferences textarea { min-width:0; }
  .banner, .toast { overflow-wrap:anywhere; }
  .toast { max-width:min(440px,calc(100% - 28px)); }
  .modal { max-height:100%; overflow:auto; }

  /* Banners */
  .banner {
    display: none; padding: 12px 16px; border-radius: 10px;
    font-size: 13px; white-space: pre-wrap; border: 1px solid transparent;
  }
  .banner.err { background: var(--err-soft); border-color: rgba(220, 38, 38, 0.25); color: var(--err-ink); }
  .banner.warn { background: var(--warn-soft); border-color: rgba(217, 119, 6, 0.25); color: var(--warn-ink); }

  .route-result { font-size:12px; color:var(--muted); line-height:1.55; padding:8px 16px; overflow-wrap:anywhere; }
  .route-result .row { flex-wrap:wrap; margin-top:8px; }
  #disconnectMessage { white-space:pre-line; max-height:40vh; overflow:auto; overflow-wrap:anywhere; }
  #disconnectModal { z-index:65; }
  @media(max-width:600px) {
    #configsList .list-row { flex-wrap:wrap; gap:8px; }
    #configsList .list-main { min-width:65%; }
    #modulesList .row { flex-wrap:wrap; }
  }

  /* Modal dialog */
  .modal-backdrop {
    position: fixed; inset: 0; z-index: 50;
    background: var(--scrim); display: none;
    align-items: center; justify-content: center; padding: 24px;
  }
  .modal-backdrop.open { display: flex; }
  .modal {
    width: 100%; max-width: 520px;
    background: var(--surface); border: 1px solid var(--border-strong);
    border-radius: 14px; padding: 20px 24px; box-shadow: var(--shadow-md);
    display: flex; flex-direction: column; gap: 16px;
  }
  .modal-head { display: flex; align-items: center; justify-content: space-between; }
  .modal-title { font-size: 16px; font-weight: 600; margin: 0; }

  /* Toast */
  .toast {
    position: fixed; right: 24px; bottom: 24px; z-index: 99;
    background: var(--text); color: var(--bg);
    padding: 10px 16px; border-radius: 8px;
    font-size: 13px; font-weight: 500;
    box-shadow: var(--shadow-md); display: none;
  }

  .empty { padding: 28px 16px; text-align: center; color: var(--muted); font-size: 13px; }
  .link-btn {
    background: none; border: none; padding: 0; color: var(--accent-ink);
    font-size: 12.5px; font-weight: 500; cursor: pointer;
  }
  .link-btn:hover { text-decoration: underline; }

  ::-webkit-scrollbar { width: 8px; height: 8px; }
  ::-webkit-scrollbar-track { background: transparent; }
  ::-webkit-scrollbar-thumb { background: var(--border-strong); border-radius: 999px; }

  /* Mobile top bar (hidden on desktop) */
  .mobile-bar { display: none; }
  .apps-list {
    max-height: 52vh; overflow-y: auto;
    border: 1px solid var(--border); border-radius: 10px;
    background: var(--bg);
  }
  .app-pick-row {
    display: flex; align-items: center; gap: 10px;
    padding: 10px 12px; border-bottom: 1px solid var(--border);
    cursor: pointer;
  }
  .app-pick-row:last-child { border-bottom: none; }
  .app-pick-row input { width: 16px; height: 16px; accent-color: var(--accent); flex-shrink: 0; margin: 0; }
  .app-pick-meta { min-width: 0; flex: 1; }
  .app-pick-name { font-size: 13px; font-weight: 500; color: var(--text); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .app-pick-pkg { font-size: 11px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

  @media (max-width: 820px) {
    .app {
      display: flex; flex-direction: column;
      height: 100vh; height: 100dvh;
    }
    .mobile-bar {
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
      padding: calc(10px + env(safe-area-inset-top)) 14px 10px;
      background: var(--surface); border-bottom: 1px solid var(--border);
      flex-shrink: 0;
    }
    .mobile-brand { display: flex; align-items: center; gap: 10px; min-width: 0; }
    .mobile-brand img { width: 28px; height: 28px; border-radius: 7px; object-fit: contain; }
    .mobile-actions { display: flex; align-items: center; gap: 6px; }
    .sidebar {
      order: 3; width: 100%; border-right: none; border-top: 1px solid var(--border);
      background: var(--surface);
      padding: 6px 6px calc(6px + env(safe-area-inset-bottom));
      flex-shrink: 0;
    }
    .sidebar .brand, .sidebar .sidebar-foot, .sidebar .sidebar-meta,
    .sidebar .sidebar-support, #sideUpdateBtn { display: none !important; }
    .nav {
      display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 2px;
      flex: none;
    }
    .nav-item {
      flex-direction: column; justify-content: center; gap: 3px;
      height: 48px; padding: 4px 2px; font-size: 10.5px; text-align: center;
      border-radius: 8px;
    }
    .nav-item .nav-count { display: none; }
    .nav-item.active {
      background: var(--accent-soft); color: var(--accent-ink);
      border-color: transparent; box-shadow: none;
    }
    .nav-item.active .ic { color: var(--accent-ink); }
    .main { order: 2; flex: 1; height: auto; min-height: 0; }
    .view { padding: 14px 14px 20px; gap: 14px; }
    .view-inner { gap: 14px; }
    .page-title { font-size: 19px; }
    .card { padding: 14px; }
    .conn-panel { padding:16px; gap:14px; }
    .conn-left { min-width: 0; width: 100%; }
    .conn-action { width: 100%; justify-content: center; height: 44px; }
    .grid-2 { grid-template-columns: 1fr; }
    .conn-panel { flex-direction:column; align-items:stretch; }
    .conn-left { flex:auto; }
    .conn-ring { width:40px; height:40px; }
    .home-controls { gap:10px; }
    .home-controls .field { min-width:0; }
    .home-controls select { min-width:0; font-size:13px; padding-left:9px; padding-right:26px; }
    .home-controls label { font-size:12px; }
    .stat-val { font-size:14px; }
    .stat-label { font-size:12px; }
    .server-row, .node-group-head { padding:2px 4px 2px 12px; gap:4px; }
    .server-row .select-node, .node-group-title { gap:8px; min-height:48px; }
    .server-row .tag { padding:1px 5px; font-size:11px; }
    .server-head .btn, #addSourceBtn, .preferences .btn { padding-inline:10px; }
    .node-ping-btn, .btn.square, .mobile-actions .btn.icon-only { width:48px; height:48px; }
    .mobile-actions .btn, #view-home .btn, #view-home select, .conn-action, .modal .btn,
    #view-settings .btn, #view-settings select, #view-settings input:not(.switch) { min-height:48px; }
    .nav-item { font-size:12px; }
    .mobile-bar { padding-block:calc(6px + env(safe-area-inset-top)) 6px; }
    .mobile-actions .btn { padding-inline:8px; }
    .form-bar { grid-template-columns: 1fr; }
    .tabs { overflow-x: auto; -webkit-overflow-scrolling: touch; flex-wrap: nowrap; }
    .tab-btn { white-space: nowrap; flex-shrink: 0; padding: 0 12px; }
    .preferences > summary { padding-inline:14px; margin-inline:-14px; }
    .setting-row { flex-wrap:nowrap; gap:8px; padding-block:10px; min-height:52px; }
    .setting-row > select { width:47%; min-width:0; }
    .wrap-setting { flex-wrap:wrap; }
    .wrap-setting > select, .wrap-setting > textarea { width:100%; }
    .setting-row > .setting-label { font-size:14px; }
    #rowAndroidBattery { flex-wrap:wrap; }
    #view-settings .setting-row .btn { padding-inline:10px; }
    .filter-bar input[type=search] { width: 100% !important; margin-left: 0 !important; }
    #baseRulesFilter { width: 100% !important; }
    .toast { left: 14px; right: 14px; bottom: 72px; text-align: center; }
    .modal-backdrop { padding: 14px; }
    .modal { padding: 16px; }
  }

  @media(max-width:370px) {
    .mobile-actions .btn span, .server-head .tag { display:none; }
    .mobile-actions .btn { width:48px; }
    .home-controls select { font-size:12px; padding-left:7px; padding-right:21px; background-position:right 5px center; }
    .server-head .row { gap:4px; }
    .server-head .btn { padding-inline:6px; }
  }
  @media(max-width:335px) {
    .home-controls { grid-template-columns:1fr; }
    .conn-title { font-size:16px; }
    .server-row, .node-group-head { padding-left:8px; }
    .node-group-title { gap:4px; }
    .stat-label { font-size:11px; }
    .nav-item { font-size:11px; }
  }
  @media (prefers-reduced-motion: reduce) {
    .refreshing .ic { animation:none; }
    *, *::before, *::after { transition: none !important; animation: none !important; }
  }
</style>
</head>
<body>
<div class="app">

  <!-- Compact top bar on mobile screens -->
  <header class="mobile-bar">
    <div class="mobile-brand">
      <img src="/assets/logo-mark.png" alt="Neeo VPN" />
      <div>
        <div class="brand-name" style="font-size:14px;">Neeo VPN</div>
        <div class="brand-meta" style="display:flex; align-items:center; gap:6px;">
          <span class="status-dot" id="mobLed"></span>
          <span id="mobState">Отключено</span>
        </div>
      </div>
    </div>
    <div class="mobile-actions">
      <button class="btn accent sm" id="mobUpdateBtn" style="display:none;" onclick="applyUpdateFromSidebar()" aria-label="Обновить приложение" title="Доступно обновление">
        <svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
        <span id="mobUpdateLabel">Обновить</span>
      </button>
      <button class="btn sec sm" onclick="openExternalURL('https://t.me/neeo_vpn_support_bot')" aria-label="Поддержка" title="Поддержка">
        <svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="M21 11.5a8.38 8.38 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.38 8.38 0 0 1-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.38 8.38 0 0 1 3.8-.9h.5a8.48 8.48 0 0 1 8 8v.5z"/></svg>
        <span>Поддержка</span>
      </button>
      <button class="btn ghost icon-only" onclick="openAboutModal()" aria-label="О программе" title="О программе">
        <svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
      </button>
    </div>
  </header>

  <!-- Sidebar (4 focused destinations) -->
  <aside class="sidebar">
    <div class="brand">
      <img src="/assets/logo-mark.png" alt="Neeo VPN" />
      <div>
        <div class="brand-name">Neeo VPN</div>
        <div class="brand-meta" id="sideModeSub"></div>
      </div>
    </div>

    <nav class="nav" aria-label="Основная навигация">
      <button class="nav-item active" aria-current="page" data-nav="home" onclick="go('home')">
        <svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/></svg>
        <span>Главное</span>
      </button>
      <button class="nav-item" data-nav="configs" onclick="go('configs')">
        <svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="8" y1="13" x2="16" y2="13"/><line x1="8" y1="17" x2="13" y2="17"/></svg>
        <span>Конфиги</span>
        <span class="nav-count" id="cntConf">0</span>
      </button>
      <button class="nav-item" data-nav="logs" onclick="go('logs')">
        <svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
        <span>Логи</span>
        <span class="nav-count" id="cntLogs">0</span>
      </button>
      <button class="nav-item" data-nav="settings" onclick="go('settings')">
        <svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
        <span>Настройки</span>
      </button>
    </nav>

    <button class="btn sec sm" id="sideUpdateBtn" style="display:none; margin:0 8px 6px; justify-content:space-between; color:var(--accent); border-color:var(--accent-border);" onclick="applyUpdateFromSidebar()">
      <span id="sideUpdateLabel">Доступно обновление</span>
      <svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
    </button>

    <button class="sidebar-support" onclick="openExternalURL('https://t.me/neeo_vpn_support_bot')">
      <svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="M21 11.5a8.38 8.38 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.38 8.38 0 0 1-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.38 8.38 0 0 1 3.8-.9h.5a8.48 8.48 0 0 1 8 8v.5z"/></svg>
      <span>Поддержка</span>
    </button>

    <div class="sidebar-meta">
      <span class="mono" id="appVerLabel">v0.8.0</span>
      <div class="sidebar-meta-links">
        <button class="meta-link" onclick="openExternalURL('https://github.com/Neeo1993/neeo-vpn')">GitHub</button>
        <span aria-hidden="true">·</span>
        <button class="meta-link" onclick="openAboutModal()">О программе</button>
      </div>
    </div>

    <div class="sidebar-foot">
      <div class="live-row">
        <span class="status-dot" id="sideLed"></span>
        <span id="sideState">Отключено</span>
      </div>
      <div class="foot-sub" id="sideNode">Сервер не выбран</div>
    </div>
  </aside>

  <!-- Main Workspace -->
  <main class="main">

    <!-- VIEW 1: HOME (ОБЗОР) -->
    <section class="view active" id="view-home">
      <div class="view-inner">
        <div class="page-head">
          <div>
            <h1 class="page-title">Главное</h1>
          </div>
          <button class="btn sec" id="addSourceBtn" disabled onclick="openSourceModal()" aria-label="Добавить подписку или сервер"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>Добавить</button>
        </div>

        <div id="errBanner" class="banner err"></div>
        <div id="warnBanner" class="banner warn"></div>

        <div class="connection-card">
          <div class="conn-panel">
            <div class="conn-left">
              <div class="conn-ring" id="connRing">
                <svg class="ic ic-lg" aria-hidden="true" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
              </div>
              <div>
                <div class="conn-title" id="heroNode">Сервер не выбран</div>
                <div class="conn-sub" id="heroMeta"></div>
                <button class="link-btn" id="homeEditConfLink" hidden onclick="openActiveConfigEditor()"></button>
              </div>
            </div>
            <button id="powerBtn" disabled class="conn-action" onclick="toggleVPN()">
              <svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/></svg>
              <span id="powerLabel">Подключить</span>
            </button>
          </div>
          <div class="stats-row" id="trafficStats" hidden>
            <div class="stat-card"><div class="stat-label">Получено</div><div class="stat-val" id="mDown">0 Б</div></div>
            <div class="stat-card"><div class="stat-label">Отправлено</div><div class="stat-val" id="mUp">0 Б</div></div>
            <div class="stat-card"><div class="stat-label">Соединения</div><div class="stat-val" id="mConns">0</div></div>
          </div>
        </div>

        <div class="home-controls">
          <div class="field">
            <label for="routingMode">Маршрутизация</label>
            <select id="routingMode" disabled onchange="setRoutingMode(this.value)">
              <option value="proxy">Всё через VPN</option>
              <option value="config">По правилам</option>
              <option value="direct">Напрямую</option>
            </select>
          </div>
          <div class="field">
            <label for="pingMode">Проверка пинга</label>
            <select id="pingMode" disabled onchange="onPingChanged()">
              <option value="connect">Соединение</option>
              <option value="tcp">TCP</option>
              <option value="icmp">ICMP</option>
            </select>
          </div>
        </div>
        <div class="server-section" hidden>
          <div class="server-head">
            <h2 class="card-title">Серверы <span class="tag num" id="cntNodes">0</span></h2>
            <div class="row">
              <button class="btn sec" id="homePingBtn" disabled onclick="pingAction()">Проверить все</button>
              <button class="btn sec square" id="refreshSubBtn" disabled title="Обновить подписки" aria-label="Обновить подписки" onclick="refreshSubscriptions()"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="M20 5v5h-5M4 19v-5h5M5 9a7.5 7.5 0 0 1 13-2l2 3M19 15a7.5 7.5 0 0 1-13 2l-2-3"/></svg></button>
            </div>
          </div>
          <div id="homeNodes" class="node-groups"></div>
        </div>
      </div>
    </section>

    <!-- VIEW 2: CONFIGS MASTER (КОНФИГИ) -->
    <section class="view" id="view-configs">
      <div class="view-inner">
        <div class="page-head">
          <div>
            <h1 class="page-title">Конфиги</h1>
            <div class="page-sub">Выбор активного профиля маршрутизации и дополнительные модули</div>
          </div>
          <button class="btn accent" id="openAddConfBtn" onclick="openAddConfigModal()">
            <svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
            <span>Добавить конфиг</span>
          </button>
        </div>

        <div class="tabs">
          <button class="tab-btn active" id="cTabProfiles" onclick="setConfigsMasterTab('profiles')">
            <span>Профили конфигов</span><span class="tab-count" id="cTabProfilesCnt">0</span>
          </button>
          <button class="tab-btn" id="cTabModules" onclick="setConfigsMasterTab('modules')">
            <span>Модули</span><span class="tab-count" id="cTabModulesCnt">0</span>
          </button>
        </div>

        <!-- Master Tab 1: Profiles List -->
        <div id="cPaneProfiles">
          <div id="configsList" class="list"></div>
        </div>

        <!-- Master Tab 2: Global Modules -->
        <div id="cPaneModules" style="display:none;">
          <div class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">Дополнительные модули</h2>
                <div class="card-hint">Применяются поверх любого конфига и сохраняются при обновлении URL</div>
              </div>
              <div class="row">
                <button class="btn sec sm" onclick="addModule()">Добавить модуль</button>
                <button class="btn accent sm" onclick="saveModules()">Сохранить</button>
              </div>
            </div>
            <div id="modulesList" style="display:flex; flex-direction:column; gap:12px;"></div>
          </div>
        </div>
      </div>
    </section>

    <!-- VIEW 3B: CONFIG DETAIL (DEDICATED SEPARATE SCREEN FOR ONE CONFIG) -->
    <section class="view" id="view-config-detail">
      <div class="view-inner">
        <div class="detail-head">
          <div class="row" style="gap:12px;">
            <button class="back-btn" onclick="closeConfigDetail()">
              <svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/></svg>
              <span>К списку конфигов</span>
            </button>
            <div>
              <h1 class="page-title" id="detailTitle" style="font-size:18px;">Конфиг</h1>
              <div class="page-sub" id="detailSubtitle"></div>
            </div>
          </div>
          <div class="row">
            <button class="btn sec sm" id="detailMakeActiveBtn" onclick="activateEditedConfig()">Сделать активным</button>
            <button class="btn sec sm" id="detailRefreshBtn" onclick="refreshEditedConfig()">Обновить из URL</button>
            <button class="btn accent" id="detailSaveBtn" onclick="saveEditedConfig()">Сохранить</button>
          </div>
        </div>

        <div id="routeWarnings" class="banner warn"></div>
        <div class="tabs">
          <button class="tab-btn active" id="dTabRules" onclick="setDetailTab('rules')">
            <span>Правила и RULE-SET</span><span class="tab-count" id="dTabRulesCnt">0</span>
          </button>
          <button class="tab-btn" id="dTabGeneral" onclick="setDetailTab('general')">
            <span>Основные параметры</span>
          </button>
          <button class="tab-btn" id="dTabRaw" onclick="setDetailTab('raw')">
            <span>Текст .conf</span>
          </button>
        </div>

        <!-- Detail Tab 1: Rules & RULE-SET Constructor -->
        <div id="dPaneRules" style="display:flex; flex-direction:column; gap:16px;">
          <div class="card">
            <div class="card-head" style="margin-bottom:12px;">
              <div>
                <h2 class="card-title">Собственные правила и RULE-SET</h2>
              </div>
              <span class="tag mono" id="customRulesCount">0</span>
            </div>

            <div class="form-bar">
              <select id="crType" onchange="updateRulePlaceholder()" aria-label="Тип правила">
                <option value="RULE-SET">RULE-SET</option>
                <option value="DOMAIN-SUFFIX">DOMAIN-SUFFIX</option>
                <option value="DOMAIN">DOMAIN</option>
                <option value="DOMAIN-KEYWORD">DOMAIN-KEYWORD</option>
                <option value="GEOIP">GEOIP</option>
                <option value="IP-ASN">IP-ASN</option>
                <option value="IP-CIDR">IP-CIDR</option>
                <option value="DST-PORT">DST-PORT</option>
                <option value="PROCESS-NAME">PROCESS-NAME</option>
              </select>
              <input id="crValue" type="text" placeholder="https://.../rules.list" aria-label="Значение правила" />
              <select id="crPolicy" aria-label="Политика">
                <option value="PROXY">PROXY</option>
                <option value="DIRECT">DIRECT</option>
                <option value="REJECT">REJECT</option>
              </select>
              <label class="check-row" style="padding:0 4px;">
                <input type="checkbox" id="crNoResolve" /> <span>no-resolve</span>
              </label>
              <button class="btn sec" onclick="addCustomRule()">Добавить</button>
            </div>

            <div class="tbl-wrap" style="margin-top:12px; min-height:84px; max-height:240px;">
              <table class="tbl">
                <thead>
                  <tr>
                    <th style="width:44px;">Вкл</th>
                    <th style="width:136px;">Тип</th>
                    <th>Значение / URL</th>
                    <th style="width:124px;">Политика</th>
                    <th style="width:96px;">Кэш</th>
                    <th style="width:108px;">Действия</th>
                  </tr>
                </thead>
                <tbody id="customRulesBody"></tbody>
              </table>
            </div>
          </div>

          <div class="card">
            <div class="card-head" style="margin-bottom:12px;">
              <div>
                <h2 class="card-title">Правила из загруженного .conf</h2>
                <div class="card-hint" id="baseRulesSummary">Всего правил: 0</div>
              </div>
              <input id="baseRulesFilter" type="search" style="width:240px;" placeholder="Поиск по правилам" oninput="renderBaseRulesTable()" />
            </div>
            <div class="tbl-wrap" style="min-height:140px; max-height:300px;">
              <table class="tbl">
                <thead>
                  <tr>
                    <th style="width:136px;">Тип</th>
                    <th>Значение / URL</th>
                    <th style="width:92px;">Политика</th>
                    <th style="width:104px;">Кэш</th>
                  </tr>
                </thead>
                <tbody id="confRulesBody"></tbody>
              </table>
            </div>
          </div>
        </div>

        <!-- Detail Tab 2: General Parameters -->
        <div id="dPaneGeneral" style="display:none;">
          <div class="card">
            <div class="grid-2">
              <div class="field">
                <label for="edName">Название профиля</label>
                <input id="edName" type="text" />
              </div>
              <div class="field">
                <label for="edSource">Источник (URL или путь)</label>
                <input id="edSource" type="text" placeholder="https://.../Config.conf" />
              </div>
              <div class="field">
                <label for="edFinal">Политика FINAL</label>
                <select id="edFinal"><option value="DIRECT">DIRECT</option><option value="PROXY">PROXY</option><option value="REJECT">REJECT</option></select>
              </div>
              <div class="field">
                <label for="edMtu">MTU</label>
                <input id="edMtu" type="number" />
              </div>
              <div class="field">
                <label for="edDns">DNS-серверы (через запятую)</label>
                <input id="edDns" type="text" />
              </div>
              <div class="field">
                <label for="edFbDns">Fallback DNS (через запятую)</label>
                <input id="edFbDns" type="text" />
              </div>
              <div class="field">
                <label for="edSkipProxy">Skip-Proxy (через запятую)</label>
                <input id="edSkipProxy" type="text" />
              </div>
              <div class="field">
                <label for="edIpv6">IPv6</label>
                <select id="edIpv6"><option value="false">Выключен</option><option value="true">Включён</option></select>
              </div>
            </div>
            <div class="field" style="margin-top:16px;">
              <label for="edTunExcl">TUN Excluded Routes (через запятую)</label>
              <input id="edTunExcl" type="text" />
            </div>
            <div class="row" style="margin-top:16px; justify-content:flex-end;">
              <button class="btn accent" onclick="applyVisualConfEdits()">Применить параметры</button>
            </div>
          </div>
        </div>

        <!-- Detail Tab 3: Raw .conf Text -->
        <div id="dPaneRaw" style="display:none;">
          <div class="card" style="display:flex; flex-direction:column; gap:12px;">
            <textarea id="confRawEditor" style="min-height:380px;" placeholder="[General]\n...\n[Rule]\n..."></textarea>
            <div class="row" style="justify-content:flex-end;">
              <button class="btn accent" onclick="saveRawConfText()">Сохранить текст</button>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- VIEW 3: LOGS (UNIFIED PROXY + CONNECTIONS + DNS + CORE) -->
    <section class="view" id="view-logs">
      <div class="view-inner" style="height:100%;">
        <div class="page-head">
          <div>
            <h1 class="page-title">Логи</h1>
            <div class="page-sub">Маршрутизация трафика, активные соединения и DNS-запросы</div>
          </div>
          <div class="row">
            <button class="btn sec sm" id="pauseBtn" onclick="togglePause()">Пауза</button>
            <button class="btn danger sm" onclick="clearLogs()">Очистить</button>
          </div>
        </div>

        <div class="tabs">
          <button class="tab-btn active" id="lTabProxy" onclick="setLogTab('proxy')">
            <span>Маршруты прокси</span><span class="tab-count" id="lCntProxy">0</span>
          </button>
          <button class="tab-btn" id="lTabConns" onclick="setLogTab('conns')">
            <span>Соединения</span><span class="tab-count" id="lCntConns">0</span>
          </button>
          <button class="tab-btn" id="lTabDns" onclick="setLogTab('dns')">
            <span>DNS</span><span class="tab-count" id="lCntDns">0</span>
          </button>
          <button class="tab-btn" id="lTabSys" onclick="setLogTab('sys')">
            <span>Ядро</span><span class="tab-count" id="lCntSys">0</span>
          </button>
        </div>

        <div class="filter-bar">
          <div class="row" id="logFilterChips"></div>
          <input id="logSearch" type="search" style="width:240px; margin-left:auto;" placeholder="Поиск" oninput="renderActiveLogTab()" />
        </div>

        <div class="tbl-wrap">
          <table class="tbl">
            <thead id="logHead"></thead>
            <tbody id="logBody"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- VIEW 4: SETTINGS -->
    <section class="view" id="view-settings">
      <div class="view-inner">
        <h1 class="page-title">Настройки</h1>
        <div class="banner warn" id="httpSources"></div>
        <section class="card">
          <h2 class="card-title">Приложение</h2>
          <div class="setting-row">
            <label class="setting-label" for="themeSelect">Оформление</label>
            <select id="themeSelect" onchange="onThemeChanged()">
              <option value="system">Как в системе</option>
              <option value="light">Светлое</option>
              <option value="dark">Тёмное</option>
            </select>
          </div>
          <label class="setting-row">
            <span class="setting-label" id="autoStartLabel">Запускать вместе с Windows</span>
            <input type="checkbox" class="switch" id="autoStart" onchange="saveConfig()">
          </label>
          <label class="setting-row">
            <span class="setting-label">Подключаться при запуске</span>
            <input type="checkbox" class="switch" id="autoConnect" onchange="saveConfig()">
          </label>
          <label class="setting-row" id="rowMinimizeToTray">
            <span class="setting-label">Сворачивать в трей при закрытии</span>
            <input type="checkbox" class="switch" id="minimizeToTray" onchange="saveConfig()">
          </label>
          <div class="setting-row" id="rowAndroidBattery" style="display:none;">
            <div class="setting-label">Работа в фоне <span class="tag" id="batteryStatusTag">Ограничено</span></div>
            <button class="btn sec" id="batteryOptBtn" onclick="requestBatteryUnrestricted()">Разрешить</button>
          </div>
        </section>

        <section class="card">
          <h2 class="card-title">Обновления</h2>
          <div class="setting-row wrap-setting">
            <div>
              <div class="setting-label">Neeo VPN <span class="tag" id="settingsVerTag">v0.8.0</span></div>
              <div class="setting-desc" id="updateStatusText"></div>
            </div>
            <div class="row">
              <button class="btn accent" id="applyUpdateBtn" style="display:none;" onclick="applyUpdate()">Обновить</button>
              <button class="btn sec" id="checkUpdateBtn" onclick="checkForUpdates()">Проверить</button>
            </div>
          </div>
          <label class="setting-row">
            <span class="setting-label">Проверять автоматически</span>
            <input type="checkbox" class="switch" id="autoCheckUpdates" onchange="updateSettingsRows(); saveConfig()">
          </label>
          <div class="setting-row" id="updateIntervalRow">
            <label class="setting-label" for="updateCheckInterval">Частота проверок</label>
            <select id="updateCheckInterval" onchange="saveConfig()">
              <option value="daily">Ежедневно</option>
              <option value="weekly">Еженедельно</option>
              <option value="monthly">Ежемесячно</option>
            </select>
          </div>
        </section>

        <details class="card preferences">
          <summary>Приложения и VPN</summary>
          <div class="setting-row wrap-setting">
            <label class="setting-label" for="splitMode" id="splitTitle">Использование VPN</label>
            <select id="splitMode" onchange="updateSettingsRows()">
              <option value="disabled">Все приложения</option>
              <option value="exclude">Кроме выбранных</option>
              <option value="include">Только выбранные</option>
            </select>
          </div>
          <div class="setting-row wrap-setting" id="splitListRow" hidden>
            <div>
              <label class="setting-label" id="splitProcsLabel" for="splitProcs">Имена процессов</label>
              <div class="setting-desc" id="splitProcsDesc"></div>
              <button class="btn sec" id="pickAppsBtn" style="display:none; margin-top:8px;" onclick="openAppsPickerModal()">Выбрать приложения</button>
            </div>
            <textarea id="splitProcs" rows="4" spellcheck="false"></textarea>
          </div>
          <div class="actions"><button class="btn accent" onclick="saveConfig('split')">Применить</button></div>
        </details>

        <details class="card preferences">
          <summary>Обновление данных</summary>
          <p class="setting-desc">Интервал в часах. Укажите 0 для обновления вручную.</p>
          <div class="setting-row">
            <label class="setting-label" for="subRefreshHours">Подписки</label>
            <input id="subRefreshHours" type="number" min="0" value="24" onchange="saveConfig()">
          </div>
          <div class="setting-row">
            <label class="setting-label" for="refreshHours">Конфиги и правила</label>
            <input id="refreshHours" type="number" min="0" value="24" onchange="saveConfig()">
          </div>
          <div class="setting-row">
            <label class="setting-label" for="geoRefreshHours">Базы GeoLite2</label>
            <input id="geoRefreshHours" type="number" min="0" value="24" onchange="saveConfig()">
          </div>
        </details>

        <details class="card preferences" id="geoOptions">
          <summary>Базы GeoLite2</summary>
          <div class="card-head">
            <div class="row">
              <span class="tag" id="countryDbPill">Country.mmdb: нет</span>
              <span class="tag" id="asnDbPill">Country-asn.mmdb: нет</span>
            </div>
          </div>
          <div class="grid-2">
            <div class="field">
              <label for="mmdbUrl">Country.mmdb (для GEOIP)</label>
              <input id="mmdbUrl" type="text" data-default-url="` + presetCountryMMDBURL + `" placeholder="https://.../GeoLite2-Country.mmdb" />
            </div>
            <div class="field">
              <label for="asnMmdbUrl">Country-asn.mmdb (для IP-ASN)</label>
              <div id="legacyASN" class="banner warn">Этот источник содержит базу стран. Для правил IP-ASN нужна база автономных систем.
                <button class="btn sec sm" onclick="useGeoDefaults(true)">Подставить только GeoLite2-ASN</button>
              </div>
              <input id="asnMmdbUrl" type="text" data-default-url="` + presetASNMMDBURL + `" oninput="updateLegacyASNWarning()" placeholder="https://.../GeoLite2-ASN.mmdb" />
            </div>
          </div>
          <div class="row" style="margin-top:16px; justify-content:flex-end; flex-wrap:wrap;">
            <button class="btn sec" onclick="useGeoDefaults()">Вернуть стандартные адреса</button>
            <button class="btn accent" id="geoSaveBtn" onclick="saveAndFetchGeo()">Сохранить и скачать</button>
          </div>
        </details>

        <details class="card preferences">
          <summary>Сеть и безопасность</summary>
          <label class="setting-row">
            <span class="setting-label">Игнорировать ошибки TLS-сертификатов</span>
            <input type="checkbox" class="switch" id="allowInsecureTls" onchange="saveConfig()">
          </label>
          <div class="setting-row wrap-setting">
            <label class="setting-label" for="proxyDnsServers">DNS в режиме «Всё через VPN»</label>
            <textarea id="proxyDnsServers" rows="3" spellcheck="false" placeholder="По одному адресу на строку"></textarea>
          </div>
          <div class="actions"><button class="btn accent" onclick="saveConfig('dns')">Сохранить DNS</button></div>
        </details>

        <details class="card preferences">
          <summary>Логи и диагностика</summary>
          <div class="setting-row">
            <label class="setting-label" for="logRetentionDays">Хранить логи, дней<span class="setting-desc">0 — не удалять</span></label>
            <input id="logRetentionDays" type="number" min="0" value="7" onchange="saveConfig()">
          </div>
          <div class="setting-row wrap-setting">
            <div class="setting-label">Отчёт для поддержки</div>
            <div class="row">
              <button class="btn sec" onclick="copyDebugReport()">Скопировать</button>
              <button class="btn sec" id="exportReport" onclick="downloadDebugReport()">Скачать</button>
            </div>
          </div>
        </details>
      </div>
    </section>

  </main>
</div>

<div class="modal-backdrop" id="sourceModal" onclick="if(event.target===this)closeSourceModal()">
  <form class="modal" role="dialog" aria-modal="true" aria-labelledby="sourceTitle" onsubmit="event.preventDefault(); addSource()">
    <div class="modal-head">
      <h2 class="modal-title" id="sourceTitle">Добавить подключение</h2>
      <button type="button" class="btn ghost square" aria-label="Закрыть" onclick="closeSourceModal()"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="M6 6l12 12M18 6 6 18"/></svg></button>
    </div>
    <div class="field">
      <label for="newSource">Ссылка на подписку или сервер</label>
      <textarea id="newSource" rows="3" placeholder="Вставьте ссылку" spellcheck="false" autocapitalize="off" autocomplete="off" autocorrect="off" aria-describedby="sourceError" oninput="validateSource()"></textarea>
      <div id="sourceError" role="alert"></div>
    </div>
    <div class="actions">
      <button type="button" class="btn sec" onclick="closeSourceModal()">Отмена</button>
      <button type="submit" class="btn accent" id="sourceSubmit" disabled>Добавить</button>
    </div>
  </form>
</div>

<!-- Modal: Add New Config -->
<div class="modal-backdrop" id="addConfModal" onclick="if(event.target===this)closeAddConfigModal()">
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="addConfModalTitle">
    <div class="modal-head">
      <h2 class="modal-title" id="addConfModalTitle">Новый конфиг</h2>
      <button class="btn ghost icon-only" aria-label="Закрыть" onclick="closeAddConfigModal()">
        <svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <div class="field">
      <label for="newConfName">Название (необязательно)</label>
      <input id="newConfName" type="text" placeholder="RU-NET" />
    </div>
    <div class="field">
      <label for="newConfSource">URL или путь к файлу .conf (оставьте пустым для пустого конфига)</label>
      <input id="newConfSource" type="text" placeholder="https://.../Config.conf" />
    </div>
    <div class="row" style="justify-content:flex-end;">
      <button class="btn sec" onclick="closeAddConfigModal()">Отмена</button>
      <button class="btn accent" id="addConfSubmitBtn" onclick="addNewConfig()">Создать</button>
    </div>
  </div>
</div>

<div class="modal-backdrop" id="disconnectModal">
  <div class="modal" role="alertdialog" aria-modal="true" aria-labelledby="disconnectTitle" aria-describedby="disconnectMessage">
    <h2 class="modal-title" id="disconnectTitle">Отключить VPN и удалить сервер?</h2>
    <div id="disconnectMessage"></div>
    <select id="finalChoice" aria-label="Итоговая политика" style="display:none;">
      <option value="">Выберите политику</option>
      <option value="PROXY">PROXY — через прокси</option>
      <option value="DIRECT">DIRECT — напрямую</option>
      <option value="REJECT">REJECT — блокировать</option>
    </select>
    <div class="row" style="justify-content:flex-end;">
      <button type="button" class="btn sec" id="disconnectCancel">Отмена</button>
      <button class="btn accent" id="disconnectAccept">Отключить и удалить</button>
    </div>
  </div>
</div>

<div class="modal-backdrop" id="geoMigrationModal">
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="geoMigrationTitle" aria-describedby="geoMigrationDesc">
    <h2 class="modal-title" id="geoMigrationTitle">Обновление источников баз GeoLite2</h2>
    <div id="geoMigrationDesc" style="font-size:13px; color:var(--text-2); line-height:1.5;">
      В новой версии изменились источники баз по умолчанию для <strong>GeoLite2 Country</strong> и <strong>GeoLite2 ASN</strong>. Заменить текущие адреса и загрузить актуальные базы?
    </div>
    <div class="mono" style="font-size:11.5px; color:var(--muted); background:var(--bg); border:1px solid var(--border); border-radius:8px; padding:10px; display:flex; flex-direction:column; gap:4px; word-break:break-all;">
      <div>Country: ` + presetCountryMMDBURL + `</div>
      <div>ASN: ` + presetASNMMDBURL + `</div>
    </div>
    <div id="geoMigrationStatus" style="display:none; font-size:12.5px; color:var(--text-2);"></div>
    <div class="row" style="justify-content:flex-end;">
      <button type="button" class="btn sec" id="geoMigrationCancelBtn" onclick="dismissGeoMigration()">Отмена</button>
      <button type="button" class="btn accent" id="geoMigrationApplyBtn" onclick="applyGeoMigration()">Обновить и загрузить</button>
    </div>
  </div>
</div>

<!-- Modal: Android Apps Picker -->
<div class="modal-backdrop" id="appsPickerModal" onclick="if(event.target===this)closeAppsPickerModal()">
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="appsPickerTitle">
    <div class="modal-head">
      <h2 class="modal-title" id="appsPickerTitle">Выбор приложений</h2>
      <button class="btn ghost icon-only" aria-label="Закрыть" onclick="closeAppsPickerModal()">
        <svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <input id="appsSearchInput" type="search" placeholder="Поиск по названию или пакету..." oninput="renderAppsPickerList()" />
    <div class="apps-list" id="appsPickerList"></div>
    <div class="row" style="justify-content:flex-end;">
      <button class="btn sec" onclick="closeAppsPickerModal()">Отмена</button>
      <button class="btn accent" onclick="applyPickedApps()">Применить</button>
    </div>
  </div>
</div>

<!-- Modal: About -->
<div class="modal-backdrop" id="aboutModal" onclick="if(event.target===this)closeAboutModal()">
  <div class="modal" style="max-width:400px;" role="dialog" aria-modal="true" aria-labelledby="aboutModalTitle">
    <div class="modal-head">
      <h2 class="modal-title" id="aboutModalTitle">О программе</h2>
      <button class="btn ghost icon-only" aria-label="Закрыть" onclick="closeAboutModal()">
        <svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <div class="about-head">
      <img src="/assets/logo-mark.png" alt="Neeo VPN" />
      <div>
        <div style="font-size:16px; font-weight:600; color:var(--text);">Neeo VPN</div>
        <div class="mono" id="aboutVer" style="font-size:12px; color:var(--text-2); margin-top:2px;">v0.8.0</div>
      </div>
    </div>
    <div class="about-kv">
      <div class="about-row">
        <span class="about-k">Репозиторий</span>
        <button class="link-btn mono" style="font-size:12px;" onclick="openExternalURL('https://github.com/Neeo1993/neeo-vpn')">github.com/Neeo1993/neeo-vpn</button>
      </div>
      <div class="about-row">
        <span class="about-k">Лицензия</span>
        <button class="link-btn" style="font-size:13px;" onclick="openExternalURL('https://github.com/Neeo1993/neeo-vpn/blob/main/LICENSE')">GNU GPLv2</button>
      </div>
    </div>
    <div class="row" style="justify-content:flex-end;">
      <button class="btn sec" onclick="closeAboutModal()">Закрыть</button>
    </div>
  </div>
</div>

<div id="toast" class="toast" role="status" aria-live="polite"></div>

<script>
let appState = null;
let currentView = 'home';
let previousNavBeforeDetail = 'configs';
let editingConf = null;
let editingCustomRules = [];
let draftModules = [];
let modulesLoaded = false;
let logsData = { proxy: [], dns: [], system: [] };
let connsData = { connections: [], downloadTotal: 0, uploadTotal: 0 };
let pingResults = {};
let activeLogTab = 'proxy';
let routeFilter = 'ALL';
let dnsFilter = 'ALL';
let paused = false;
let busyConnecting = false;

const androidUI = document.documentElement.hasAttribute('data-android');
let androidPort = null;
let _sessionToken = '';
function getApiToken() {
  if (_sessionToken) return _sessionToken;
  if (androidUI) throw new Error('Нет связи с ядром');
  if (typeof window.__NEEO_TOKEN__ === 'string' && window.__NEEO_TOKEN__) {
    _sessionToken = window.__NEEO_TOKEN__;
    return _sessionToken;
  }
  try {
    const params = new URLSearchParams(window.location.search);
    const urlTok = params.get('token');
    if (urlTok) {
      _sessionToken = urlTok;
      window.history.replaceState(null, '', window.location.pathname || '/');
      return _sessionToken;
    }
  } catch (_) {}
  return '';
}

function apiFetch(path, options = {}) {
  const h = Object.assign({}, options.headers);
  const tok = getApiToken();
  if (tok) h['X-Neeo-Token'] = tok;
  if (androidUI) {
    options.mode = 'same-origin';
    options.redirect = 'error';
  }
  return fetch(path, Object.assign({}, options, { headers: h }));
}

async function api(path, method='GET', body=null, extraHeaders={}) {
  const res = await apiFetch(path, {
    method,
    headers: Object.assign(body ? {'Content-Type':'application/json'} : {}, extraHeaders),
    body: body ? JSON.stringify(body) : null
  });
  const text = await res.text();
  let data = {};
  if (text) {
    try { data = JSON.parse(text); }
    catch (_) { data = { error: text.trim() }; }
  }
  if (!res.ok) {
    if (res.status === 409 && (data.http_consent || data.choose_final)) {
      const choose = !!data.choose_final;
      const answer = await confirmDisconnect(data.error, choose ? 'Итоговая политика' : 'Незащищённое соединение', 'Продолжить', choose);
      if (!answer) throw new Error('Действие отменено');
      const headers = Object.assign({}, extraHeaders);
      if (choose) headers['X-Neeo-Final'] = answer;
      else {
        const ids = (headers['X-Neeo-Allow-HTTP'] || '').split(',').filter(Boolean);
        headers['X-Neeo-Allow-HTTP'] = ids.concat(data.http_consent.ids).join(',');
      }
      return api(path, method, body, headers);
    }
    const err = new Error(data.error || ('HTTP ' + res.status));
    err.sentHeaders = extraHeaders;
    if (res.status === 409) err.confirmNodeID = data.confirm_node_id;
    throw err;
  }
  return data;
}

let toastTimer = null;
function toast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.style.display = 'block';
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.style.display = 'none'; }, 3000);
}

function applyTheme(mode) {
  let effective = mode || 'light';
  if (effective === 'system') {
    effective = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  document.documentElement.setAttribute('data-theme', effective);
  if (androidPort) androidPort.postMessage('theme:' + effective);
}

async function onThemeChanged() {
  const mode = document.getElementById('themeSelect').value;
  applyTheme(mode);
  await saveConfig();
}

function updateSettingsRows() {
  document.getElementById('splitListRow').hidden = document.getElementById('splitMode').value === 'disabled';
  document.getElementById('updateIntervalRow').hidden = !document.getElementById('autoCheckUpdates').checked;
}

async function onPingChanged() {
  cancelPing();
  pingResults = {};
  renderNodes(appState.nodes);
  await saveConfig('ping');
}

function go(viewName) {
  currentView = viewName;
  const navHighlight = viewName === 'config-detail' ? 'configs' : viewName;
  document.querySelectorAll('.nav-item').forEach(el => {
    el.classList.toggle('active', el.dataset.nav === navHighlight);
    if (el.dataset.nav === navHighlight) el.setAttribute('aria-current', 'page');
    else el.removeAttribute('aria-current');
  });
  document.querySelectorAll('.view').forEach(el => {
    el.classList.toggle('active', el.id === 'view-' + viewName);
  });
  if (viewName === 'logs') renderActiveLogTab();
  refreshLiveView();
}

function fmtBytes(n) {
  n = Number(n || 0);
  const u = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n : n.toFixed(1)) + ' ' + u[i];
}

function esc(s) {
  return String(s || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

let inputsLoaded = false;
let formBaseline = {};
let stateQueue = Promise.resolve();
let stateBusy = 0;
function loadState(fillInputs=true, force=false) {
  ++stateBusy;
  const next = stateQueue.then(() => readState(fillInputs, force));
  stateQueue = next.catch(() => {}).finally(() => { --stateBusy; });
  return next;
}

async function readState(fillInputs, force) {
  const prior = appState;
  const query = prior && !force ? '&config=' + prior.config_rev + '&nodes=' + prior.nodes_rev : '';
  const next = await api('/api/state?compact=1' + query);
  const oldNode = selectedNodeID(), oldProfile = selectedProfileID();
  if (prior && prior.nodes_rev !== next.nodes_rev) {
    cancelPing();
    pingResults = {};
  }
  appState = Object.assign({}, prior, next);
  if (!fillInputs && inputsLoaded && !next.config && !('nodes' in next) &&
      JSON.stringify(prior.status) === JSON.stringify(next.status) &&
      JSON.stringify(prior.update) === JSON.stringify(next.update) &&
      JSON.stringify(prior.warnings) === JSON.stringify(next.warnings) &&
      prior.battery_unrestricted === next.battery_unrestricted) return;
  const st = appState.status || {};
  const cfg = appState.config || {};
  const nodes = appState.nodes || [];
  const conf = appState.conf || {};

  applyTheme(cfg.theme || 'light');
  applyPlatformUI(appState.platform || '', !!appState.battery_unrestricted);
  if (appState.version) {
    const vStr = 'v' + appState.version;
    document.getElementById('appVerLabel').textContent = vStr;
    document.getElementById('settingsVerTag').textContent = vStr;
    document.getElementById('aboutVer').textContent = vStr;
  }
  renderUpdateUI(appState.update || {});
  updateStatusUI(st, cfg, nodes, conf);
  if (appState.geo_migration_080_prompt && !geoMigrationShown) {
    geoMigrationShown = true;
    openGeoMigrationModal();
  }
  if (next.config || oldProfile !== selectedProfileID()) renderConfigsList(cfg);
  updateGeoPills(conf);

  if (fillInputs || !inputsLoaded) {
    inputsLoaded = true;
    if (!collapsedGroupsDirty && Array.isArray(cfg.collapsed_groups)) {
      collapsedGroups = new Set(cfg.collapsed_groups.filter(g => typeof g === 'string' && g.trim()));
      try { localStorage.setItem('neeo_collapsed_groups', JSON.stringify(Array.from(collapsedGroups))); } catch (_) {}
    }
    const defPing = cfg.default_ping_mode || 'connect';
    document.getElementById('subRefreshHours').value = cfg.sub_refresh_hours ?? 24;
    document.getElementById('refreshHours').value = cfg.conf_refresh_hours ?? 24;
    document.getElementById('geoRefreshHours').value = cfg.geo_refresh_hours ?? 24;
    document.getElementById('logRetentionDays').value = cfg.log_retention_days ?? 7;
    document.getElementById('pingMode').value = defPing;
    const proxyDns = Array.isArray(cfg.proxy_dns_servers) && cfg.proxy_dns_servers.length
      ? cfg.proxy_dns_servers
      : ['https://dns.adguard-dns.com/dns-query', 'https://9.9.9.9/dns-query'];
    document.getElementById('proxyDnsServers').value = proxyDns.join('\n');
    document.getElementById('allowInsecureTls').checked = !!cfg.allow_insecure_tls;
    document.getElementById('autoStart').checked = !!cfg.auto_start;
    document.getElementById('autoConnect').checked = cfg.auto_connect !== false;
    document.getElementById('minimizeToTray').checked = cfg.minimize_to_tray !== false;
    document.getElementById('autoCheckUpdates').checked = cfg.auto_check_updates !== false;
    document.getElementById('updateCheckInterval').value = cfg.update_check_interval || 'daily';
    document.getElementById('mmdbUrl').value = cfg.country_mmdb_url || '';
    document.getElementById('asnMmdbUrl').value = cfg.asn_mmdb_url || '';
    document.getElementById('splitMode').value = cfg.split_tunnel_mode || 'disabled';
    document.getElementById('splitProcs').value = (cfg.split_tunnel_processes || []).join('\n');
    document.getElementById('themeSelect').value = cfg.theme || 'light';
    draftModules = (cfg.modules || []).map(m => Object.assign({}, m));
    modulesLoaded = true;
    renderModules();
    updateSettingsRows();
    formBaseline = collectConfig();
  }

  if ('nodes' in next || 'sources' in next || oldNode !== selectedNodeID() || fillInputs) renderNodes(nodes);

  const errEl = document.getElementById('errBanner');
  if (st.last_error) { errEl.style.display = 'block'; errEl.textContent = st.last_error; }
  else errEl.style.display = 'none';

  const warnEl = document.getElementById('warnBanner');
  const warns = [...(appState.warnings || [])];
  const pending = (cfg.configs || []).filter(c => c.pending_id);
  pending.forEach(c => warns.push('«' + c.name + '» · FINAL ' + c.effective_final + ' → ' + c.pending_final + '. Подтвердите изменение в разделе «Конфиги».'));
  const current = (cfg.configs || []).find(c => c.id === cfg.active_config_id);
  const effMode = (st.state === 'connected' && st.routing_mode) ? st.routing_mode : (cfg.routing_mode || 'config');
  if (effMode === 'config') {
    (current?.diagnostics || []).forEach(w => { if (!warns.includes(w)) warns.push(w); });
  }
  if (current?.result?.startsWith('Обновление не применено')) warns.push(current.result);
  const hosts = [...new Set(Object.values(cfg.http_approved || {}))];
  const http = document.getElementById('httpSources');
  http.textContent = hosts.length ? 'Разрешена загрузка без шифрования по HTTP · ' + hosts.join(', ') : '';
  http.style.display = hosts.length ? 'block' : 'none';
  updateLegacyASNWarning();
  if (cfg.asn_mmdb_url === legacyASNUrl) warns.push('В старом пресете вместо ASN загружается база стран. Обновите адреса в «Настройки» → «Базы GeoLite2».');
  if (warns.length) { warnEl.style.display = 'block'; warnEl.textContent = warns.join('\n'); }
  else warnEl.style.display = 'none';
}

function openAboutModal() {
  document.getElementById('aboutModal').classList.add('open');
}
function closeAboutModal() {
  document.getElementById('aboutModal').classList.remove('open');
}

let androidAppsCache = [];
let androidAppsSelected = new Set();

function applyPlatformUI(platform, batteryUnrestricted) {
  const isAndroid = platform === 'android';
  document.getElementById('exportReport').textContent = isAndroid ? 'Поделиться' : 'Скачать';
  document.getElementById('rowMinimizeToTray').style.display = isAndroid ? 'none' : '';
  document.getElementById('rowAndroidBattery').style.display = isAndroid ? '' : 'none';
  if (isAndroid) {
    const tag = document.getElementById('batteryStatusTag');
    const btn = document.getElementById('batteryOptBtn');
    if (batteryUnrestricted) {
      tag.textContent = 'Без ограничений';
      tag.className = 'tag direct';
      btn.textContent = 'Настроить';
    } else {
      tag.textContent = 'Ограничено';
      tag.className = 'tag warn';
      btn.textContent = 'Разрешить';
    }
  }
  document.getElementById('autoStartLabel').textContent = isAndroid
    ? 'Запускать при включении устройства'
    : 'Запускать вместе с Windows';
  document.getElementById('splitTitle').textContent = isAndroid
    ? 'Приложения с VPN'
    : 'Программы с VPN';
  document.getElementById('splitProcsLabel').textContent = isAndroid
    ? 'Пакеты приложений'
    : 'Имена процессов';
  document.getElementById('splitProcsDesc').textContent = isAndroid
    ? 'Выберите из списка или укажите пакеты по одному на строку'
    : 'По одному имени на строку';
  document.getElementById('splitProcs').placeholder = isAndroid
    ? 'com.whatsapp\nru.sberbankmobile\norg.telegram.messenger'
    : 'steam.exe\ndiscord.exe\nqbittorrent.exe';
  document.getElementById('pickAppsBtn').style.display = isAndroid ? 'inline-flex' : 'none';
}

async function requestBatteryUnrestricted() {
  try {
    await api('/api/android/battery-optimization', 'POST');
  } catch (e) {
    toast('Ошибка: ' + e.message);
  }
}

async function openAppsPickerModal() {
  const cur = (document.getElementById('splitProcs').value || '').split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
  androidAppsSelected = new Set(cur);
  document.getElementById('appsSearchInput').value = '';
  document.getElementById('appsPickerList').innerHTML = '<div class="empty">Загрузка списка приложений...</div>';
  document.getElementById('appsPickerModal').classList.add('open');
  try {
    const res = await api('/api/android/apps');
    androidAppsCache = (res.apps || []).slice().sort((a, b) => (a.label || a.package_name).localeCompare(b.label || b.package_name));
    renderAppsPickerList();
  } catch (e) {
    document.getElementById('appsPickerList').innerHTML = '<div class="empty">Ошибка: ' + esc(e.message) + '</div>';
  }
}

function closeAppsPickerModal() {
  document.getElementById('appsPickerModal').classList.remove('open');
}

function togglePickedApp(pkg, checked) {
  if (checked) androidAppsSelected.add(pkg);
  else androidAppsSelected.delete(pkg);
}

let appsPickerBound = false;
function renderAppsPickerList() {
  const q = (document.getElementById('appsSearchInput').value || '').trim().toLowerCase();
  const list = androidAppsCache.filter(a => {
    if (!q) return true;
    return (a.label || '').toLowerCase().includes(q) || (a.package_name || '').toLowerCase().includes(q);
  });
  const el = document.getElementById('appsPickerList');
  if (!appsPickerBound) {
    appsPickerBound = true;
    el.addEventListener('change', (ev) => {
      const cb = ev.target && ev.target.closest ? ev.target.closest('input[type="checkbox"][data-pkg]') : null;
      if (cb) togglePickedApp(cb.dataset.pkg, cb.checked);
    });
  }
  if (!list.length) {
    el.innerHTML = '<div class="empty">Приложения не найдены</div>';
    return;
  }
  el.innerHTML = list.map(a => {
    const chk = androidAppsSelected.has(a.package_name) ? 'checked' : '';
    const pkgEsc = esc(a.package_name);
    return '<label class="app-pick-row">'
      + '<input type="checkbox" ' + chk + ' data-pkg="' + pkgEsc + '" />'
      + '<div class="app-pick-meta">'
      + '<div class="app-pick-name">' + esc(a.label || a.package_name) + '</div>'
      + '<div class="app-pick-pkg mono">' + pkgEsc + '</div>'
      + '</div>'
      + (a.system ? '<span class="tag">sys</span>' : '')
      + '</label>';
  }).join('');
}

async function applyPickedApps() {
  document.getElementById('splitProcs').value = Array.from(androidAppsSelected).sort().join('\n');
  closeAppsPickerModal();
  await saveConfig('split');
}

function renderUpdateUI(upd) {
  const statusEl = document.getElementById('updateStatusText');
  const applyBtn = document.getElementById('applyUpdateBtn');
  const checkBtn = document.getElementById('checkUpdateBtn');
  const sideBtn = document.getElementById('sideUpdateBtn');
  const sideLbl = document.getElementById('sideUpdateLabel');
  const mobBtn = document.getElementById('mobUpdateBtn');
  const mobLbl = document.getElementById('mobUpdateLabel');

  if (upd && upd.applying) {
    statusEl.textContent = 'Загрузка и установка обновления v' + (upd.latest_version || '') + '...';
    applyBtn.style.display = 'inline-flex';
    applyBtn.disabled = true;
    applyBtn.textContent = 'Обновление...';
    checkBtn.disabled = true;
    sideBtn.style.display = 'inline-flex';
    sideBtn.disabled = true;
    sideLbl.textContent = 'Обновление...';
    if (mobBtn) { mobBtn.style.display = 'inline-flex'; mobBtn.disabled = true; mobLbl.textContent = 'Обновление...'; }
    return;
  }
  applyBtn.disabled = false;
  applyBtn.textContent = 'Обновить';
  sideBtn.disabled = false;
  if (mobBtn) mobBtn.disabled = false;

  if (!upd || (!upd.checked_at && !upd.error && !upd.available)) {
    statusEl.textContent = '';
    applyBtn.style.display = 'none';
    sideBtn.style.display = 'none';
    if (mobBtn) mobBtn.style.display = 'none';
    return;
  }
  if (upd.error) {
    statusEl.textContent = 'Ошибка проверки: ' + upd.error;
    applyBtn.style.display = 'none';
    sideBtn.style.display = 'none';
    if (mobBtn) mobBtn.style.display = 'none';
    return;
  }
  if (upd.available) {
    statusEl.textContent = 'Доступна версия v' + upd.latest_version;
    const hasAsset = !!upd.download_url;
    applyBtn.style.display = hasAsset ? 'inline-flex' : 'none';
    sideLbl.textContent = 'Обновить до v' + upd.latest_version;
    sideBtn.style.display = hasAsset ? 'inline-flex' : 'none';
    if (mobBtn) { mobLbl.textContent = 'v' + upd.latest_version; mobBtn.style.display = hasAsset ? 'inline-flex' : 'none'; }
  } else {
    statusEl.textContent = 'Установлена последняя версия';
    applyBtn.style.display = 'none';
    sideBtn.style.display = 'none';
    if (mobBtn) mobBtn.style.display = 'none';
  }
}

let geoMigrationShown = false;
function openGeoMigrationModal() {
  const st = document.getElementById('geoMigrationStatus');
  st.style.display = 'none';
  st.textContent = '';
  document.getElementById('geoMigrationApplyBtn').disabled = false;
  document.getElementById('geoMigrationCancelBtn').disabled = false;
  document.getElementById('geoMigrationModal').classList.add('open');
}
function closeGeoMigrationModal() {
  document.getElementById('geoMigrationModal').classList.remove('open');
}
async function dismissGeoMigration() {
  const cancelBtn = document.getElementById('geoMigrationCancelBtn');
  const applyBtn = document.getElementById('geoMigrationApplyBtn');
  cancelBtn.disabled = true;
  applyBtn.disabled = true;
  try {
    await api('/api/geo/migration-080', 'POST', { action: 'dismiss' });
    if (appState) appState.geo_migration_080_prompt = false;
    closeGeoMigrationModal();
  } catch (e) {
    cancelBtn.disabled = false;
    applyBtn.disabled = false;
    toast('Ошибка: ' + e.message);
  }
}
async function applyGeoMigration() {
  const cancelBtn = document.getElementById('geoMigrationCancelBtn');
  const applyBtn = document.getElementById('geoMigrationApplyBtn');
  const st = document.getElementById('geoMigrationStatus');
  cancelBtn.disabled = true;
  applyBtn.disabled = true;
  st.style.display = 'block';
  st.textContent = 'Загрузка и проверка новых баз GeoLite2...';
  try {
    const res = await api('/api/geo/migration-080', 'POST', { action: 'apply' });
    if (appState) appState.geo_migration_080_prompt = false;
    closeGeoMigrationModal();
    await loadState(true, true);
    toast(res.warnings?.length ? ('Базы обновлены. ' + res.warnings.join(' ')) : 'Базы GeoLite2 и GeoLite2 ASN обновлены');
  } catch (e) {
    cancelBtn.disabled = false;
    applyBtn.disabled = false;
    st.style.display = 'block';
    st.textContent = 'Ошибка: ' + e.message;
  }
}

async function applyUpdateFromSidebar() {
  if (appState && appState.update && appState.update.applying) return;
  go('settings');
  await applyUpdate();
}

async function checkForUpdates() {
  const btn = document.getElementById('checkUpdateBtn');
  btn.disabled = true; btn.textContent = 'Проверка...';
  try {
    const res = await api('/api/updates/check', 'POST');
    const upd = res.update || {};
    if (appState) appState.update = upd;
    renderUpdateUI(upd);
    if (upd.error) toast('Ошибка проверки обновлений');
    else if (upd.available) toast('Доступна версия v' + upd.latest_version);
    else toast('Установлена последняя версия');
  } catch (e) {
    toast('Ошибка: ' + e.message);
  } finally {
    btn.disabled = false; btn.textContent = 'Проверить';
  }
}

async function applyUpdate() {
  const btn = document.getElementById('applyUpdateBtn');
  const checkBtn = document.getElementById('checkUpdateBtn');
  const sideBtn = document.getElementById('sideUpdateBtn');
  const sideLbl = document.getElementById('sideUpdateLabel');
  const statusEl = document.getElementById('updateStatusText');
  btn.disabled = true;
  btn.textContent = 'Обновление...';
  checkBtn.disabled = true;
  if (sideBtn) { sideBtn.disabled = true; }
  if (sideLbl) { sideLbl.textContent = 'Обновление...'; }
  statusEl.textContent = 'Загрузка и установка обновления, приложение перезапустится автоматически...';
  try {
    await api('/api/updates/apply', 'POST');
    toast('Обновление загружено, перезапуск...');
  } catch (e) {
    toast('Ошибка обновления: ' + e.message);
    btn.disabled = false;
    btn.textContent = 'Обновить';
    checkBtn.disabled = false;
    if (sideBtn) { sideBtn.disabled = false; }
    await loadState(false);
  }
}

async function openExternalURL(url) {
  if (!url) return;
  try {
    await api('/api/open-url', 'POST', { url });
  } catch (e) {
    toast('Ошибка: ' + e.message);
  }
}

function updateGeoPills(conf) {
  const cPill = document.getElementById('countryDbPill');
  cPill.textContent = 'Country.mmdb: ' + (conf.country_mmdb_cached ? 'загружена' : 'нет');
  cPill.className = 'tag ' + (conf.country_mmdb_cached ? 'direct' : '');

  const aPill = document.getElementById('asnDbPill');
  aPill.textContent = 'Country-asn.mmdb: ' + (conf.asn_mmdb_cached ? 'загружена' : 'нет');
  aPill.className = 'tag ' + (conf.asn_mmdb_cached ? 'direct' : '');
}

function selectedNodeID() {
  const st = appState?.status || {};
  const cfg = appState?.config || {};
  const selected = st.state === 'connected' ? st : cfg;
  if (selected.node_selection_required) return '';
  const id = selected.active_node_id;
  const source = selected.active_node_source_id;
  if (source && !appState?.nodes?.some(n => n.id === id && n.source_id === source)) return '';
  return id || (!selected.active_node_name && appState?.nodes?.[0]?.id) || '';
}

function selectedProfileID() {
  const st = appState?.status || {};
  if (st.state === 'connected' && st.routing_mode === 'config') return st.active_config_id || '';
  return appState?.config?.active_config_id || '';
}

function updateStatusUI(st, cfg, nodes) {
  const isOn = st.state === 'connected';
  const isErr = st.state === 'error';
  const btn = document.getElementById('powerBtn');
  const lbl = document.getElementById('powerLabel');
  const ring = document.getElementById('connRing');
  const led = document.getElementById('sideLed');
  const sideState = document.getElementById('sideState');
  const mobLed = document.getElementById('mobLed');
  const mobState = document.getElementById('mobState');

  if (busyConnecting) {
    btn.className = 'conn-action'; btn.disabled = true; lbl.textContent = 'Подождите...';
    ring.className = 'conn-ring busy'; led.className = 'status-dot busy'; sideState.textContent = 'Изменение...';
    mobLed.className = 'status-dot busy'; mobState.textContent = 'Изменение...';
  } else if (isOn) {
    btn.className = 'conn-action on'; btn.disabled = false; lbl.textContent = 'Отключить';
    ring.className = 'conn-ring on'; led.className = 'status-dot on'; sideState.textContent = 'Подключено';
    mobLed.className = 'status-dot on'; mobState.textContent = 'Подключено';
  } else if (isErr) {
    btn.className = 'conn-action'; btn.disabled = false; lbl.textContent = 'Повторить';
    ring.className = 'conn-ring err'; led.className = 'status-dot err'; sideState.textContent = 'Ошибка';
    mobLed.className = 'status-dot err'; mobState.textContent = 'Ошибка';
  } else {
    btn.className = 'conn-action'; btn.disabled = false; lbl.textContent = 'Подключить';
    ring.className = 'conn-ring'; led.className = 'status-dot'; sideState.textContent = 'Отключено';
    mobLed.className = 'status-dot'; mobState.textContent = 'Отключено';
  }

  const activeId = selectedNodeID();
  const activeNode = (nodes || []).find(n => n.id === activeId);
  const nodeName = (isOn && st.active_node_name) || activeNode?.name || cfg.active_node_name || 'Сервер не выбран';
  document.getElementById('heroNode').textContent = nodeName;
  document.getElementById('sideNode').textContent = nodeName;
  const mode = ((isOn && st.routing_mode) || cfg.routing_mode || 'config').toLowerCase();
  const routing = document.getElementById('routingMode');
  routing.value = mode;
  routing.disabled = busyConnecting;
  document.getElementById('sideModeSub').textContent = routing.selectedOptions[0]?.textContent || '';
  document.getElementById('trafficStats').hidden = !isOn;
  const empty = !nodes.length && !isOn;
  btn.hidden = empty;
  const firstUse = empty && !appState.sources?.length;
  const add = document.getElementById('addSourceBtn');
  const target = document.querySelector(firstUse ? '#view-home .conn-panel' : '#view-home .page-head');
  if (add.parentElement !== target) target.appendChild(add);
  add.classList.toggle('accent', firstUse);
  add.classList.toggle('sec', !firstUse);
  document.querySelector('.connection-card').classList.toggle('first-use', firstUse);
  if (!isOn && !activeId) btn.disabled = true;
  if (empty) {
    document.getElementById('heroNode').textContent = appState.sources?.length ? 'Нет доступных серверов' : 'Добавьте первое подключение';
  }
  document.getElementById('heroMeta').textContent = empty
    ? (appState.sources?.length ? 'Попробуйте обновить подписки' : 'Нужна ссылка на подписку или сервер')
    : !isOn && !activeNode ? 'Выберите сервер из списка'
    : mode === 'direct' ? 'Напрямую, без VPN'
    : isOn ? 'Подключено' : 'Готов к подключению';
  document.getElementById('cntNodes').textContent = nodes.length;
  document.getElementById('homePingBtn').disabled = !nodes.length;
  document.getElementById('pingMode').disabled = false;
  updateSourceButtons();
  const configs = cfg.configs || [];
  document.getElementById('cntConf').textContent = configs.length;
  document.getElementById('cTabProfilesCnt').textContent = configs.length;
  document.getElementById('cTabModulesCnt').textContent = modulesLoaded ? draftModules.length : (cfg.modules || []).length;

  const activeProf = configs.find(c => c.id === selectedProfileID());
  const profileName = (isOn && st.active_conf_name) || activeProf?.name;
  const edit = document.getElementById('homeEditConfLink');
  edit.hidden = mode !== 'config' || empty;
  edit.textContent = profileName ? 'Конфиг · ' + profileName : 'Выбрать конфиг';
}

async function changeConnection(action) {
  if (busyConnecting || !appState || !inputsLoaded) return;
  busyConnecting = true;
  updateStatusUI(appState.status, appState.config, appState.nodes);
  try {
    await action();
  } catch (e) {
    toast(e.message);
  } finally {
    try { await loadState(false); }
    catch (e) { toast('Не удалось получить состояние VPN. ' + e.message); }
    busyConnecting = false;
    updateStatusUI(appState.status, appState.config, appState.nodes);
  }
}

async function setRoutingMode(mode) {
  await changeConnection(async () => {
    await api('/api/routing-mode', 'POST', { mode });
    toast('Маршрутизация изменена');
  });
}

/* ---------- SERVERS ---------- */
const LOCAL_CONNECTIONS_GROUP = 'Локальные подключения';
let renderedNodeGroups = [];
let pingPending = {};
let collapsedGroups = new Set();
let collapsedGroupsDirty = false;
try {
  const savedCollapsed = JSON.parse(localStorage.getItem('neeo_collapsed_groups') || '[]');
  if (Array.isArray(savedCollapsed)) {
    savedCollapsed.forEach(g => { if (typeof g === 'string' && g.trim()) collapsedGroups.add(g); });
  }
} catch (_) {}

function getNodeGroupName(n) {
  if (!n) return 'Подписка';
  const g = (n.group || '').trim();
  if ((n.protocol || '').toLowerCase() === 'naive' || g === 'Naive' || g === 'Ручные серверы' || g === LOCAL_CONNECTIONS_GROUP) {
    return LOCAL_CONNECTIONS_GROUP;
  }
  return g || 'Подписка';
}

function nodePingSortRank(node) {
  const p = node && pingResults[node.id];
  if (!p || typeof p.delay_ms !== 'number') return { bucket: 1, delay: 0 };
  if (p.delay_ms < 0) return { bucket: 2, delay: 0 };
  return { bucket: 0, delay: p.delay_ms };
}

function sortNodesByPing(nodes) {
  return nodes
    .map((node, idx) => ({ node, idx, rank: nodePingSortRank(node) }))
    .sort((a, b) => {
      if (a.rank.bucket !== b.rank.bucket) return a.rank.bucket - b.rank.bucket;
      if (a.rank.bucket === 0 && a.rank.delay !== b.rank.delay) return a.rank.delay - b.rank.delay;
      return a.idx - b.idx;
    })
    .map(item => item.node);
}

function buildNodeGroups(nodes) {
  const groups = new Map();
  for (const n of (nodes || [])) {
    const name = getNodeGroupName(n);
    const key = name === LOCAL_CONNECTIONS_GROUP || !n.source_id ? name : 'source:' + n.source_id;
    if (!groups.has(key)) groups.set(key, {key, name, nodes: []});
    groups.get(key).nodes.push(n);
  }
  const ordered = Array.from(groups.values()).filter(g => g.key !== LOCAL_CONNECTIONS_GROUP);
  if (groups.has(LOCAL_CONNECTIONS_GROUP)) ordered.push(groups.get(LOCAL_CONNECTIONS_GROUP));
  for (const g of ordered) g.nodes = sortNodesByPing(g.nodes);
  return ordered;
}

let collapsedSave = Promise.resolve();
function saveCollapsedGroups() {
  const list = Array.from(collapsedGroups);
  try { localStorage.setItem('neeo_collapsed_groups', JSON.stringify(list)); } catch (_) {}
  if (appState && appState.config) appState.config.collapsed_groups = list;
  collapsedGroupsDirty = true;
  const save = collapsedSave.then(() => api('/api/collapsed-groups', 'POST', { groups: list }))
    .catch(() => {})
    .finally(() => { if (save === collapsedSave) collapsedGroupsDirty = false; });
  collapsedSave = save;
}

function toggleNodeGroup(groupIdx) {
  const grp = renderedNodeGroups[groupIdx];
  if (!grp) return;
  if (collapsedGroups.has(grp.key)) collapsedGroups.delete(grp.key);
  else collapsedGroups.add(grp.key);
  saveCollapsedGroups();
  renderNodes((appState && appState.nodes) || []);
  document.querySelector('[data-group="' + groupIdx + '"]')?.focus({preventScroll:true});
}

function renderPingTag(nodeId) {
  if (pingPending[nodeId]) return '<span class="tag mono">...</span>';
  const p = pingResults[nodeId];
  if (!p) return '';
  if (p.delay_ms < 0) return '<span class="tag err mono">Нет ответа</span>';
  const cls = p.delay_ms <= 180 ? 'direct' : (p.delay_ms <= 350 ? 'warn' : 'err');
  return '<span class="tag ' + cls + ' mono">' + p.delay_ms + ' мс</span>';
}

const pingIcon = '<svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>';
const refreshSubIcon = '<svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>';
const deleteIcon = '<svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="M4 6h16M9 6V3h6v3m-9 0 1 15h10l1-15M10 10v7m4-7v7"/></svg>';
const chevIcon = '<svg class="ic node-group-chev" aria-hidden="true" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>';
const pingTags = new Map();

function refreshSubButton(source, name) {
  if (!source || source.source_id === 'manual') return '';
  const title = 'Обновить подписку ' + name;
  return '<button type="button" class="node-ping-btn refresh-sub-btn" aria-label="' + esc(title) + '" title="' + esc(title)
    + '" data-refresh-sub="' + esc(source.source_id) + '">' + refreshSubIcon + '</button>';
}

function removeButton(source, name) {
  const title = (source.source_id === 'manual' ? 'Удалить сервер ' : 'Удалить подписку ') + name;
  return '<button type="button" class="node-ping-btn remove-source" aria-label="' + esc(title) + '" title="' + esc(title)
    + '" data-remove="' + esc(source.key) + '">' + deleteIcon + '</button>';
}

function renderNodes(nodes) {
  pingTags.clear();
  const activeId = selectedNodeID();
  const sources = appState.sources || [];
  const subscriptions = new Map(), manual = new Map(), shown = new Set();
  for (const src of sources) {
    if (src.source_id === 'manual') manual.set(src.node_id, src);
    else subscriptions.set(src.source_id, src);
  }
  renderedNodeGroups = buildNodeGroups(nodes);
  // 0.8.0 persisted display labels. Keep the same source collapsed after a rename.
  let migrated = false;
  for (const grp of renderedNodeGroups) {
    if (grp.key !== grp.name && collapsedGroups.delete(grp.name)) {
      collapsedGroups.add(grp.key);
      migrated = true;
    }
  }
  if (migrated) saveCollapsedGroups();
  const html = renderedNodeGroups.map((grp, gIdx) => {
    const collapsed = collapsedGroups.has(grp.key);
    const groupBusy = grp.nodes.every(n => !!pingPending[n.id]);
    const src = grp.name !== LOCAL_CONNECTIONS_GROUP && subscriptions.get(grp.nodes[0].source_id);
    if (src) shown.add(src.key);
    const names = new Map();
    for (const n of grp.nodes) names.set(n.name, (names.get(n.name) || 0) + 1);
    const rows = collapsed ? '' : grp.nodes.map(n => {
      const active = n.id === activeId;
      const item = n.source_id === 'manual' && manual.get(n.id);
      if (item) shown.add(item.key);
      const id = esc(n.id);
      const label = esc(n.name);
      const info = esc((n.protocol || '').toUpperCase() + ' · ' + n.server + ':' + n.port);
      const detail = names.get(n.name) > 1 ? '<span class="list-meta">' + info + '</span>' : '';
      return '<div class="list-row server-row' + (active ? ' selected' : '') + '">'
        + '<button type="button" class="select-node" data-select="' + id + '" aria-pressed="' + active + '" title="' + info + '">'
        + '<span class="radio-dot ' + (active ? 'on' : '') + '"></span><span class="node-name">' + label + detail + '</span></button>'
        + '<span data-ping="' + id + '">' + renderPingTag(n.id) + '</span>'
        + '<button type="button" class="node-ping-btn" title="Проверить пинг" aria-label="Проверить пинг сервера ' + label + '" '
        + (pingPending[n.id] ? 'disabled ' : '') + 'data-test-node="' + id + '">' + pingIcon + '</button>'
        + (item ? removeButton(item, n.name) : '') + '</div>';
    }).join('');
    return '<div class="node-group' + (collapsed ? ' collapsed' : '') + '"><div class="node-group-head">'
      + '<button type="button" class="node-group-title" aria-expanded="' + !collapsed + '" data-group="' + gIdx + '">'
      + chevIcon + '<span class="node-group-name">' + esc(grp.name) + '</span><span class="tag num">' + grp.nodes.length + '</span></button>'
      + '<button type="button" class="node-ping-btn group-ping" data-test-group="' + gIdx + '" aria-label="Проверить пинг группы ' + esc(grp.name) + '" '
      + (groupBusy ? 'disabled ' : '') + 'title="Проверить пинг группы">' + pingIcon + '</button>'
      + (src ? refreshSubButton(src, grp.name) : '')
      + (src ? removeButton(src, grp.name) : '') + '</div><div class="list">' + rows + '</div></div>';
  }).join('');

  // A collapsed group, a failed download or a Naive-only subscription must not
  // turn a visible source into a different deletion target.
  const localIDs = new Set(nodes.filter(n => n.source_id === 'manual').map(n => n.id));
  const counts = new Map();
  for (const n of nodes) counts.set(n.source_id, (counts.get(n.source_id) || 0) + 1);
  const extra = sources.map((src, index) => {
    if (shown.has(src.key) || (src.source_id === 'manual' && localIDs.has(src.node_id))) return '';
    const count = counts.get(src.source_id);
    const desc = src.source_id === 'manual' ? 'Ручной сервер' : count ? 'Подписка · локальные подключения' : 'Подписка без серверов';
    const name = src.source_id === 'manual' ? src.name : src.name + ' · №' + (index + 1);
    return '<div class="list-row server-row"><div class="list-main"><div class="node-name">' + esc(name)
      + '</div><div class="list-meta">' + desc + '</div></div>' + refreshSubButton(src, name) + removeButton(src, name) + '</div>';
  }).join('');
  document.getElementById('homeNodes').innerHTML = html + (extra ? '<div class="list">' + extra + '</div>' : '');
  document.querySelector('.server-section').hidden = !nodes.length && !sources.length;
  updateSourceButtons();
  if (pingJob) document.querySelectorAll('[data-ping]').forEach(el => {
    pingTags.set(el.dataset.ping, el);
  });
}

function activePingMode(forceMode) {
  if (forceMode) return forceMode;
  const sel = document.getElementById('pingMode');
  if (sel && sel.value) return sel.value;
  return (appState && appState.config && appState.config.default_ping_mode) || 'connect';
}

let pingJob = null;
function pingAction(mode) {
  if (pingJob) { cancelPing(); renderNodes(appState?.nodes || []); }
  else runPing(mode);
}
function cancelPing() {
  if (!pingJob) return;
  pingJob.abort();
  pingJob = null;
  pingPending = {};
  document.getElementById('homePingBtn').textContent = 'Проверить все';
}

async function runPing(forceMode, nodeIds, label) {
  const mode = activePingMode(forceMode);
  const allNodes = appState?.nodes || [];
  if (!allNodes.length) return;
  cancelPing();
  const job = pingJob = new AbortController();
  const targetIds = nodeIds?.length ? nodeIds : allNodes.map(n => n.id);
  targetIds.forEach(id => { pingPending[id] = true; });
  document.getElementById('homePingBtn').textContent = 'Остановить';
  renderNodes(allNodes);
  try {
    const body = nodeIds?.length ? {mode, node_ids: targetIds} : {mode};
    const res = await apiFetch('/api/ping?stream=1', {
      method: 'POST', signal: job.signal, headers: {'Content-Type':'application/json'}, body: JSON.stringify(body)
    });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const reader = res.body?.getReader();
    const decoder = reader ? new TextDecoder() : null;
    let buffer = '', completed = false;
    while (job === pingJob) {
      const chunk = reader ? await reader.read() : null;
      if (job !== pingJob || chunk?.done) break;
      buffer += reader ? decoder.decode(chunk.value, {stream:true}) : await res.text();
      if (job !== pingJob) return;
      const lines = buffer.split('\n');
      buffer = lines.pop();
      for (const line of lines) {
        if (!line.trim()) continue;
        const r = JSON.parse(line);
        if (r.done) { completed = true; continue; }
        pingResults[r.node_id] = r;
        delete pingPending[r.node_id];
        const el = pingTags.get(r.node_id);
        if (el && foreground()) {
          el.innerHTML = renderPingTag(r.node_id);
          el.nextElementSibling.disabled = false;
        }
      }
      if (!reader) break;
    }
    if (job !== pingJob) return;
    if (!completed) throw new Error('Ответ прерван');
    toast('Проверка завершена');
  } catch (e) {
    if (job === pingJob) toast('Ошибка пинга: ' + e.message);
  } finally {
    if (job === pingJob) {
      cancelPing();
      if (foreground()) renderNodes(appState?.nodes || []);
    }
  }
}

async function runPingNode(nodeId) {
  if (!nodeId) return;
  const node = ((appState && appState.nodes) || []).find(n => n.id === nodeId);
  await runPing(null, [nodeId], node ? node.name : '');
}

async function runPingGroup(groupIdx) {
  const grp = renderedNodeGroups[groupIdx];
  if (!grp || !grp.nodes || !grp.nodes.length) return;
  await runPing(null, grp.nodes.map(n => n.id), grp.name);
}

let sourceBusy = false;
function updateSourceButtons() {
  const hasSubs = appState?.sources?.some(s => s.source_id !== 'manual');
  const refresh = document.getElementById('refreshSubBtn');
  refresh.hidden = !hasSubs;
  refresh.disabled = sourceBusy || busyConnecting;
  document.getElementById('addSourceBtn').disabled = sourceBusy || busyConnecting || !appState;
  document.querySelectorAll('[data-remove], [data-refresh-sub]').forEach(btn => btn.disabled = sourceBusy || busyConnecting);
}

function openSourceModal() {
  if (sourceBusy || busyConnecting || !inputsLoaded) return;
  document.getElementById('toast').style.display = 'none';
  document.getElementById('sourceModal').classList.add('open');
  validateSource();
  document.getElementById('newSource').focus();
}

function closeSourceModal() {
  if (sourceBusy) return;
  document.getElementById('sourceModal').classList.remove('open');
  document.getElementById('newSource').value = '';
  document.getElementById('addSourceBtn').focus({preventScroll:true});
}

function validateSource() {
  const raw = document.getElementById('newSource').value.trim();
  const many = /[\r\n]/.test(raw);
  document.getElementById('sourceError').textContent = many ? 'Вставьте одну ссылку' : '';
  const submit = document.getElementById('sourceSubmit');
  submit.disabled = sourceBusy || !raw || many;
  submit.textContent = !raw || many ? 'Добавить' : /^https?:\/\//i.test(raw) ? 'Добавить подписку' : 'Добавить сервер';
}

async function addSource() {
  if (sourceBusy || document.getElementById('sourceSubmit').disabled) return;
  const input = document.getElementById('newSource');
  const raw = input.value.trim();
  const subscription = /^https?:\/\//i.test(raw);
  sourceBusy = input.readOnly = true;
  updateSourceButtons();
  const submit = document.getElementById('sourceSubmit');
  submit.disabled = true;
  submit.textContent = 'Добавление…';
  const dismiss = document.querySelectorAll('#sourceModal button[type=button]');
  dismiss.forEach(b => b.disabled = true);
  let saved = false;
  try {
    await api('/api/config', 'POST', {source_edit:{add:raw}});
    saved = true;
  } catch (e) {
    document.getElementById('sourceError').textContent = e.message;
  } finally {
    sourceBusy = input.readOnly = false;
    dismiss.forEach(b => b.disabled = false);
    updateSourceButtons();
    if (!saved) {
      submit.disabled = false;
      submit.textContent = 'Добавить';
      input.focus();
    }
  }
  if (!saved) return;
  closeSourceModal();
  cancelPing();
  if (subscription) {
    await refreshSubscriptions(true);
  } else {
    toast('Сервер добавлен');
    await loadState(false).catch(() => toast('Сервер сохранён. Не удалось обновить список'));
  }
}

async function refreshSubscriptions(added=false) {
  if (sourceBusy || busyConnecting) return;
  const refresh = document.getElementById('refreshSubBtn');
  sourceBusy = true;
  updateSourceButtons();
  refresh.classList.add('refreshing');
  refresh.setAttribute('aria-busy','true');
  try {
    if (added) {
      await loadState(false);
      toast('Подписка добавлена. Загружаем серверы…');
    }
    await api('/api/refresh-nodes?compact=1', 'POST');
    await loadState(false);
    const latest = appState.sources.filter(s => s.source_id !== 'manual').pop();
    const available = latest && appState.nodes.some(n => n.source_id === latest.source_id);
    toast(added ? (available ? 'Подписка добавлена' : 'Подписка сохранена. Новых серверов нет')
      : appState.warnings?.length ? 'Проверьте предупреждения об обновлении' : 'Подписки обновлены');
  } catch (e) {
    toast(added ? 'Подписка сохранена. Не удалось загрузить серверы' : e.message);
    await loadState(false).catch(() => {});
  } finally {
    sourceBusy = false;
    refresh.classList.remove('refreshing');
    refresh.removeAttribute('aria-busy');
    updateSourceButtons();
  }
}

async function removeSource(button) {
  if (sourceBusy || busyConnecting) return;
  const source = appState.sources.find(s => s.key === button.dataset.remove);
  if (!source) return;
  const manual = source.source_id === 'manual';
  const name = button.closest('.node-group-head, .server-row')?.querySelector('.node-group-name, .node-name')?.textContent || source.name;
  const message = manual ? '«' + source.name + '» исчезнет из списка.' :
    '«' + name + '» и все серверы этой подписки будут удалены из приложения.';
  if (!await confirmDisconnect(message, manual ? 'Удалить сервер?' : 'Удалить подписку?', 'Удалить')) return;
  sourceBusy = true;
  updateSourceButtons();
  const patch = {source_edit:{remove:source.key}};
  try {
    try {
      await api('/api/config', 'POST', patch);
    } catch (e) {
      if (!e.confirmNodeID) throw e;
      if (!await confirmDisconnect(e.message, 'Отключить VPN?')) return;
      await api('/api/config', 'POST', patch, Object.assign({}, e.sentHeaders, {'X-Neeo-Confirm-Disconnect':e.confirmNodeID}));
    }
    cancelPing();
    toast(manual ? 'Сервер удалён' : 'Подписка удалена');
  } catch (e) {
    toast(e.message);
  } finally {
    await loadState(false).catch(() => {});
    sourceBusy = false;
    updateSourceButtons();
  }
}

async function refreshOneSubscription(sourceId, button) {
  if (!sourceId || sourceBusy || busyConnecting) return;
  sourceBusy = true;
  if (button) {
    button.classList.add('refreshing');
    button.setAttribute('aria-busy', 'true');
  }
  updateSourceButtons();
  try {
    await api('/api/refresh-nodes?compact=1', 'POST', { source_id: sourceId });
    await loadState(false);
    toast(appState.warnings?.length ? 'Проверьте предупреждения об обновлении' : 'Подписка обновлена');
  } catch (e) {
    toast(e.message);
    await loadState(false).catch(() => {});
  } finally {
    sourceBusy = false;
    if (button) {
      button.classList.remove('refreshing');
      button.removeAttribute('aria-busy');
    }
    updateSourceButtons();
  }
}

document.getElementById('homeNodes').addEventListener('click', event => {
  const button = event.target.closest('button');
  if (!button || button.disabled) return;
  const action = button.dataset;
  if (action.remove) removeSource(button);
  else if (action.refreshSub) refreshOneSubscription(action.refreshSub, button);
  else if (action.select) selectNode(action.select);
  else if (action.testNode) runPingNode(action.testNode);
  else if (action.testGroup) runPingGroup(Number(action.testGroup));
  else if (action.group) toggleNodeGroup(Number(action.group));
});

function closeTopModal() {
  if (document.getElementById('disconnectModal').classList.contains('open')) {
    document.getElementById('disconnectCancel').click();
    return true;
  }
  const modal = document.querySelector('.modal-backdrop.open');
  if (!modal) return false;
  const close = {sourceModal:closeSourceModal, addConfModal:closeAddConfigModal,
    appsPickerModal:closeAppsPickerModal, aboutModal:closeAboutModal}[modal.id];
  if (close) close();
  return !!close;
}

document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && !e.defaultPrevented && closeTopModal()) e.preventDefault();
});
document.getElementById('sourceModal').addEventListener('keydown', e => {
  if (e.key === 'Enter' && e.target.id === 'newSource' && !e.isComposing) {
    e.preventDefault();
    addSource();
  }
  if (e.key === 'Tab') {
    const items = Array.from(e.currentTarget.querySelectorAll('button:enabled,textarea'));
    const i = items.indexOf(document.activeElement);
    e.preventDefault();
    items[(i + (e.shiftKey ? -1 : 1) + items.length) % items.length].focus();
  }
});

async function selectNode(id) {
  await changeConnection(async () => {
    const name = appState.nodes.find(n => n.id === id)?.name || '';
    const res = await api('/api/nodes/select', 'POST', { id });
    toast(res.status.state === 'connected' ? 'Подключено к ' + res.status.active_node_name : 'Выбран сервер: ' + name);
  });
}

/* ---------- CONFIGS MASTER & DETAIL ---------- */
function setConfigsMasterTab(tab) {
  document.getElementById('cTabProfiles').classList.toggle('active', tab === 'profiles');
  document.getElementById('cTabModules').classList.toggle('active', tab === 'modules');
  document.getElementById('cPaneProfiles').style.display = tab === 'profiles' ? 'block' : 'none';
  document.getElementById('cPaneModules').style.display = tab === 'modules' ? 'block' : 'none';
}

function openAddConfigModal() {
  document.getElementById('newConfName').value = '';
  document.getElementById('newConfSource').value = '';
  document.getElementById('addConfModal').classList.add('open');
  setTimeout(() => document.getElementById('newConfSource').focus(), 40);
}
function closeAddConfigModal() {
  document.getElementById('addConfModal').classList.remove('open');
}

function renderConfigsList(cfg) {
  const list = cfg.configs || [];
  const activeId = selectedProfileID();
  const el = document.getElementById('configsList');
  if (!el._delegated) {
    el._delegated = true;
    el.addEventListener('click', (ev) => {
      const target = ev.target.closest('[data-cfg-action]');
      if (!target || !el.contains(target)) return;
      const action = target.getAttribute('data-cfg-action');
      const id = target.getAttribute('data-cfg-id') || '';
      if (!id) return;
      if (['apply','keep','restore'].includes(action)) decideConfig(id, action, target.dataset.token);
      else if (action === 'select') selectConfigProfile(id);
      else if (action === 'detail') openConfigDetail(id, 'configs');
      else if (action === 'refresh') refreshConfigProfile(id);
      else if (action === 'delete') deleteConfigProfile(id);
    });
  }
  if (!list.length) {
    el.innerHTML = '<div class="empty">Нет сохранённых конфигов. Нажмите «Добавить конфиг», чтобы загрузить .conf по ссылке или создать свой.</div>';
    return;
  }
  el.innerHTML = list.map(c => {
    const isAct = c.id === activeId;
    const crCount = appState.rule_counts?.[c.id] || 0;
    const safeId = esc(c.id);
    function decision(action, token, text) {
      return '<button class="btn sm ' + (action === 'apply' ? 'accent' : 'sec') + '" data-cfg-action="' + action + '" data-cfg-id="' + safeId + '" data-token="' + esc(token) + '">' + text + '</button>';
    }
    const actions = c.pending_id
      ? decision('keep', c.pending_id, 'Оставить текущую') + decision('apply', c.pending_id, 'Применить новую')
      : (c.can_restore ? decision('restore', c.revision, 'Вернуть предыдущую версию') : '');
    const report = (c.result || c.effective_final || actions)
      ? '<div class="route-result">' + (c.effective_final ? 'FINAL ' + esc(c.effective_final) + ' · ' : '')
        + esc([c.last_attempt, c.result].filter(Boolean).join(' · '))
        + (c.pending_id ? '<div>Для остального трафика предлагается FINAL ' + esc(c.pending_final) + '</div>' : '')
        + (actions ? '<div class="row">' + actions + '</div>' : '') + '</div>' : '';
    return '<div class="list-row ' + (isAct ? 'selected' : '') + '">'
      + '<span class="radio-dot ' + (isAct ? 'on' : '') + '" style="cursor:pointer;" data-cfg-action="select" data-cfg-id="' + safeId + '"></span>'
      + '<div class="list-main" style="cursor:pointer;" data-cfg-action="select" data-cfg-id="' + safeId + '">'
      + '<div class="list-title">'
      + '<span>' + esc(c.name) + '</span>'
      + (isAct ? '<span class="tag proxy">Активный</span>' : '')
      + (crCount > 0 ? '<span class="tag direct">+' + crCount + ' правил</span>' : '')
      + '</div>'
      + '<div class="list-meta">' + esc(c.source || 'Локальный конфиг') + (c.last_updated ? (' · обновлён ' + esc(c.last_updated)) : '') + '</div>'
      + '</div>'
      + '<div class="row">'
      + '<button class="btn sec sm" data-cfg-action="detail" data-cfg-id="' + safeId + '">Настроить</button>'
      + '<button class="btn ghost sm icon-only" title="Обновить конфиг и зависимости" aria-label="Обновить" data-cfg-action="refresh" data-cfg-id="' + safeId + '"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg></button>'
      + '<button class="btn ghost sm icon-only" title="Удалить конфиг" aria-label="Удалить" data-cfg-action="delete" data-cfg-id="' + safeId + '"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg></button>'
      + '</div></div>' + report;
  }).join('');
}

async function decideConfig(id, action, token) {
  if (action === 'restore' && !await confirmDisconnect('Текущие правила и связанные списки будут заменены предыдущей версией.', 'Восстановить конфиг?', 'Восстановить')) return;
  try {
    const res = await api('/api/configs/decision', 'POST', { id, action, token });
    if (editingConf?.id === id && action !== 'keep') renderConfigDetail(res.conf);
    toast(action === 'keep' ? 'Оставлена текущая версия' : 'Версия применена');
  } catch (e) { toast(e.message); }
  finally { await loadState(false); }
}

function openActiveConfigEditor() {
  const id = selectedProfileID();
  if (!id) { go('configs'); return; }
  openConfigDetail(id, 'home');
}

async function openConfigDetail(id, returnTo='configs') {
  try {
    previousNavBeforeDetail = returnTo;
    const insp = await api('/api/configs/inspect?id=' + encodeURIComponent(id));
    renderConfigDetail(insp);
    setDetailTab('rules');
    go('config-detail');
  } catch (e) { toast('Ошибка: ' + e.message); }
}

function closeConfigDetail() {
  go(previousNavBeforeDetail || 'configs');
}

function renderConfigDetail(conf) {
  editingConf = conf;
  const notice = document.getElementById('routeWarnings');
  notice.textContent = (conf.warnings || []).join('\n');
  notice.style.display = notice.textContent ? 'block' : 'none';
  editingCustomRules = (conf.custom_rules || []).map(r => Object.assign({}, r));

  const isActive = selectedProfileID() === conf.id;
  document.getElementById('detailTitle').textContent = conf.name || 'Конфиг';
  document.getElementById('detailSubtitle').textContent = (conf.source || 'Локальный конфиг') + (conf.last_updated ? (' · обновлён ' + conf.last_updated) : '');
  document.getElementById('detailMakeActiveBtn').style.display = isActive ? 'none' : 'inline-flex';
  document.getElementById('detailRefreshBtn').textContent = conf.source ? 'Обновить из URL' : 'Обновить зависимости';

  document.getElementById('edName').value = conf.name || '';
  document.getElementById('edSource').value = conf.source || '';
  document.getElementById('confRawEditor').value = conf.raw || '';

  const g = (conf.parsed && conf.parsed.general) || {};
  document.getElementById('edMtu').value = g.mtu || 1420;
  document.getElementById('edFinal').value = (conf.parsed && conf.parsed.final && conf.parsed.final.policy) || conf.fallback_final || 'PROXY';
  document.getElementById('edDns').value = (g.dns_servers || []).join(', ');
  document.getElementById('edFbDns').value = (g.fallback_dns_servers || []).join(', ');
  document.getElementById('edSkipProxy').value = (g.skip_proxy || []).join(', ');
  document.getElementById('edIpv6').value = g.ipv6 ? 'true' : 'false';
  document.getElementById('edTunExcl').value = (g.tun_excluded_routes || []).join(', ');

  const baseCount = ((conf.parsed && conf.parsed.rules) || []).length;
  document.getElementById('dTabRulesCnt').textContent = baseCount + editingCustomRules.length;

  renderCustomRulesTable();
  renderBaseRulesTable();
}

function setDetailTab(tab) {
  document.getElementById('dTabRules').classList.toggle('active', tab === 'rules');
  document.getElementById('dTabGeneral').classList.toggle('active', tab === 'general');
  document.getElementById('dTabRaw').classList.toggle('active', tab === 'raw');
  document.getElementById('dPaneRules').style.display = tab === 'rules' ? 'flex' : 'none';
  document.getElementById('dPaneGeneral').style.display = tab === 'general' ? 'block' : 'none';
  document.getElementById('dPaneRaw').style.display = tab === 'raw' ? 'block' : 'none';
}

async function addNewConfig() {
  const name = document.getElementById('newConfName').value.trim();
  const source = document.getElementById('newConfSource').value.trim();
  const btn = document.getElementById('addConfSubmitBtn');
  btn.disabled = true; btn.textContent = source ? 'Загружаю...' : 'Создаю...';
  try {
    const res = await api('/api/configs/add', 'POST', { name, source });
    closeAddConfigModal();
    await loadState(false);
    toast('Конфиг «' + res.profile.name + '» добавлен');
    renderConfigDetail(res.conf);
    setDetailTab('rules');
    previousNavBeforeDetail = 'configs';
    go('config-detail');
  } catch (e) {
    toast('Ошибка: ' + e.message);
  } finally {
    btn.disabled = false; btn.textContent = 'Создать';
  }
}

async function selectConfigProfile(id) {
  await changeConnection(async () => {
    await api('/api/configs/select', 'POST', { id });
    toast('Активный конфиг изменён');
    if (editingConf && editingConf.id === id) {
      document.getElementById('detailMakeActiveBtn').style.display = 'none';
    }
  });
}

async function activateEditedConfig() {
  if (!editingConf) return;
  await selectConfigProfile(editingConf.id);
}

async function refreshConfigProfile(id) {
  toast('Обновляю конфиг и RULE-SET...');
  try {
    const res = await api('/api/configs/refresh', 'POST', { id });
    if (editingConf && editingConf.id === id) renderConfigDetail(res.conf);
    await loadState(false);
    const c = appState.config.configs.find(c => c.id === id);
    toast(c?.pending_id ? 'Изменилась политика FINAL. Подтвердите её в разделе «Конфиги»' : 'Конфиг обновлён');
  } catch (e) { toast('Ошибка обновления: ' + e.message); }
}

async function refreshEditedConfig() {
  if (!editingConf) return;
  await refreshConfigProfile(editingConf.id);
}

async function deleteConfigProfile(id) {
  try {
    await api('/api/configs/delete', 'POST', { id });
    toast('Конфиг удалён');
    await loadState(false);
  } catch (e) { toast('Ошибка: ' + e.message); }
}

function updateRulePlaceholder() {
  const t = document.getElementById('crType').value;
  const map = {
    'RULE-SET': 'https://.../rules.list',
    'DOMAIN-SUFFIX': 'youtube.com',
    'DOMAIN': 'api.example.com',
    'DOMAIN-KEYWORD': 'google',
    'GEOIP': 'RU',
    'IP-ASN': '13335',
    'IP-CIDR': '1.1.1.0/24',
    'DST-PORT': '3724',
    'PROCESS-NAME': 'steam.exe'
  };
  document.getElementById('crValue').placeholder = map[t] || '';
}

function addCustomRule() {
  if (!editingConf) return;
  const type = document.getElementById('crType').value;
  const value = document.getElementById('crValue').value.trim();
  const policy = document.getElementById('crPolicy').value;
  const noResolve = document.getElementById('crNoResolve').checked;
  if (!value) { toast('Укажите значение или URL'); return; }
  if (type === 'DST-PORT' && (!/^[0-9]+$/.test(value) || Number(value) < 1 || Number(value) > 65535)) {
    toast('Укажите номер порта от 1 до 65535');
    return;
  }
  editingCustomRules.push({
    id: 'cr-' + Date.now() + '-' + Math.floor(Math.random()*1000),
    enabled: true, type, value, policy, no_resolve: noResolve
  });
  document.getElementById('crValue').value = '';
  document.getElementById('crNoResolve').checked = false;
  renderCustomRulesTable();
}

function renderCustomRulesTable() {
  document.getElementById('customRulesCount').textContent = editingCustomRules.length;
  const baseCount = ((editingConf && editingConf.parsed && editingConf.parsed.rules) || []).length;
  document.getElementById('dTabRulesCnt').textContent = baseCount + editingCustomRules.length;

  const body = document.getElementById('customRulesBody');
  if (!editingCustomRules.length) {
    body.innerHTML = '<tr><td colspan="6" class="empty">Своих правил и RULE-SET пока нет</td></tr>';
    return;
  }
  const rsMap = {};
  ((editingConf && editingConf.rule_sets) || []).forEach(r => { rsMap[r.url] = r; });

  body.innerHTML = editingCustomRules.map((r, i) => {
    let cacheCell = '—';
    if (r.type === 'RULE-SET') {
      const info = rsMap[r.value];
      cacheCell = info && info.cached
        ? '<span class="tag direct mono">' + fmtBytes(info.size_bytes) + '</span>'
        : '<span class="tag warn">сохраните</span>';
    }
    return '<tr>'
      + '<td><input type="checkbox" style="width:15px; height:15px; accent-color:var(--accent);" ' + (r.enabled ? 'checked' : '') + ' onchange="editingCustomRules[' + i + '].enabled=this.checked" /></td>'
      + '<td class="mono">' + esc(r.type) + (r.no_resolve ? ' <span class="tag">no-res</span>' : '') + '</td>'
      + '<td class="wrap selectable mono">' + esc(r.value) + '</td>'
      + '<td><select style="height:26px; font-size:12px; padding:0 28px 0 8px; background-position:right 8px center;" onchange="editingCustomRules[' + i + '].policy=this.value">'
      + '<option value="PROXY" ' + (r.policy==='PROXY'?'selected':'') + '>PROXY</option>'
      + '<option value="DIRECT" ' + (r.policy==='DIRECT'?'selected':'') + '>DIRECT</option>'
      + '<option value="REJECT" ' + (r.policy==='REJECT'?'selected':'') + '>REJECT</option>'
      + '</select></td>'
      + '<td>' + cacheCell + '</td>'
      + '<td><div class="row" style="gap:4px;">'
      + '<button class="btn ghost sm icon-only" aria-label="Выше" onclick="moveCustomRule(' + i + ',-1)"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><polyline points="18 15 12 9 6 15"/></svg></button>'
      + '<button class="btn ghost sm icon-only" aria-label="Ниже" onclick="moveCustomRule(' + i + ',1)"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg></button>'
      + '<button class="btn ghost sm icon-only" aria-label="Удалить" onclick="delCustomRule(' + i + ')"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>'
      + '</div></td></tr>';
  }).join('');
}

function moveCustomRule(i, dir) {
  const j = i + dir;
  if (j < 0 || j >= editingCustomRules.length) return;
  const tmp = editingCustomRules[i];
  editingCustomRules[i] = editingCustomRules[j];
  editingCustomRules[j] = tmp;
  renderCustomRulesTable();
}

function delCustomRule(i) {
  editingCustomRules.splice(i, 1);
  renderCustomRulesTable();
}

function renderBaseRulesTable() {
  const rules = (editingConf && editingConf.parsed && editingConf.parsed.rules) || [];
  const rsList = (editingConf && editingConf.rule_sets) || [];
  document.getElementById('baseRulesSummary').textContent = 'Правил: ' + rules.length + ' · RULE-SET: ' + rsList.length;

  const q = (document.getElementById('baseRulesFilter').value || '').toLowerCase();
  const rsMap = {};
  rsList.forEach(r => { rsMap[r.url] = r; });

  const filtered = rules.filter(r => !q || (r.type + ' ' + r.value + ' ' + r.policy).toLowerCase().includes(q));
  document.getElementById('confRulesBody').innerHTML = filtered.length ? filtered.map(r => {
    let cacheCell = '—';
    if (r.type === 'RULE-SET') {
      const info = rsMap[r.value];
      cacheCell = info && info.cached
        ? '<span class="tag direct mono">' + fmtBytes(info.size_bytes) + '</span>'
        : '<span class="tag err">не загружен</span>';
    }
    const pCls = r.policy === 'DIRECT' ? 'direct' : (r.policy === 'REJECT' ? 'reject' : 'proxy');
    return '<tr><td class="mono">' + esc(r.type) + '</td><td class="wrap selectable mono">' + esc(r.value) + '</td><td><span class="tag ' + pCls + '">' + esc(r.policy) + '</span></td><td>' + cacheCell + '</td></tr>';
  }).join('') : '<tr><td colspan="4" class="empty">Правила не найдены</td></tr>';
}

function buildRawFromGeneralFields() {
  const raw = document.getElementById('confRawEditor').value;
  const lines = raw.replace(/\r\n/g, '\n').split('\n');
  const updates = {
    'mtu': document.getElementById('edMtu').value.trim(),
    'ipv6': document.getElementById('edIpv6').value,
    'dns-server': document.getElementById('edDns').value.trim(),
    'fallback-dns-server': document.getElementById('edFbDns').value.trim(),
    'skip-proxy': document.getElementById('edSkipProxy').value.trim(),
    'tun-excluded-routes': document.getElementById('edTunExcl').value.trim()
  };
  const finalPolicy = document.getElementById('edFinal').value;
  let section = '';
  let sawFinal = false;
  let sawGeneralSection = false;
  const seenKeys = {};
  const out = lines.map(line => {
    const t = line.trim();
    if (t.startsWith('[') && t.endsWith(']')) {
      section = t.slice(1, -1).toLowerCase();
      if (section === 'general') sawGeneralSection = true;
      return line;
    }
    if (section === 'general' && t.includes('=')) {
      const k = t.split('=')[0].trim().toLowerCase();
      if (Object.prototype.hasOwnProperty.call(updates, k)) {
        seenKeys[k] = true;
        if (updates[k] !== '') return k + ' = ' + updates[k];
      }
    }
    if (section === 'rule' && t.toUpperCase().startsWith('FINAL,')) {
      sawFinal = true;
      return 'FINAL,' + finalPolicy + (/,\s*dns-failed\b/i.test(t) ? ',dns-failed' : '');
    }
    return line;
  });
  const missingGeneral = Object.keys(updates).filter(k => !seenKeys[k] && updates[k] !== '').map(k => k + ' = ' + updates[k]);
  if (missingGeneral.length) {
    if (sawGeneralSection) {
      const idx = out.findIndex(l => l.trim().toLowerCase() === '[general]');
      out.splice(idx + 1, 0, ...missingGeneral);
    } else {
      out.unshift('[General]', ...missingGeneral, '');
    }
  }
  if (!sawFinal) {
    out.push('', '[Rule]', 'FINAL,' + finalPolicy);
  }
  return out.join('\n');
}

async function saveEditedConfig(overrideRaw) {
  if (!editingConf) return;
  const btn = document.getElementById('detailSaveBtn');
  btn.disabled = true; btn.textContent = 'Сохраняю...';
  try {
    let rawToSave = overrideRaw;
    if (rawToSave === undefined) {
      const generalOpen = document.getElementById('dPaneGeneral').style.display !== 'none';
      if (generalOpen) {
        rawToSave = buildRawFromGeneralFields();
        document.getElementById('confRawEditor').value = rawToSave;
      } else {
        rawToSave = document.getElementById('confRawEditor').value;
      }
    }
    const payload = {
      id: editingConf.id,
      name: document.getElementById('edName').value.trim() || editingConf.name,
      source: document.getElementById('edSource').value.trim(),
      raw_cache: rawToSave,
      last_updated: editingConf.last_updated,
      revision: editingConf.revision,
      custom_rules: editingCustomRules
    };
    const res = await api('/api/configs/update', 'POST', payload);
    renderConfigDetail(res.conf);
    toast('Изменения сохранены');
    await loadState(false);
  } catch (e) {
    toast('Ошибка: ' + e.message);
  } finally {
    btn.disabled = false; btn.textContent = 'Сохранить';
  }
}

function applyVisualConfEdits() {
  const nextRaw = buildRawFromGeneralFields();
  document.getElementById('confRawEditor').value = nextRaw;
  saveEditedConfig(nextRaw);
}

function saveRawConfText() {
  saveEditedConfig(document.getElementById('confRawEditor').value);
}

const legacyASNUrl = 'https://raw.githubusercontent.com/runetfreedom/russia-blocked-geoip/release/Country-asn.mmdb';
function updateLegacyASNWarning() {
  const legacy = document.getElementById('asnMmdbUrl').value.trim() === legacyASNUrl;
  document.getElementById('legacyASN').style.display = legacy ? 'block' : 'none';
}

function useGeoDefaults(asnOnly = false) {
  const country = document.getElementById('mmdbUrl');
  const asn = document.getElementById('asnMmdbUrl');
  if (!asnOnly) country.value = country.dataset.defaultUrl;
  asn.value = asn.dataset.defaultUrl;
  updateLegacyASNWarning();
  toast('Нажмите «Сохранить и скачать» для применения');
}

async function saveAndFetchGeo() {
  const btn = document.getElementById('geoSaveBtn');
  btn.disabled = true; btn.textContent = 'Загружаю...';
  try {
    const res = await api('/api/geo/refresh', 'POST', {
      country:document.getElementById('mmdbUrl').value.trim(), asn:document.getElementById('asnMmdbUrl').value.trim()
    });
    if (res.conf) updateGeoPills(res.conf);
    toast(res.warnings?.length ? ('Проверка баз. ' + res.warnings.join(' ')) : 'Базы GeoLite2 проверены');
    await loadState(false);
  } catch (e) { toast('Ошибка: ' + e.message); }
  finally { btn.disabled = false; btn.textContent = 'Сохранить и скачать'; }
}

/* ---------- MODULES ---------- */
function renderModules() {
  const el = document.getElementById('modulesList');
  document.getElementById('cTabModulesCnt').textContent = draftModules.length;
  if (!draftModules.length) { el.innerHTML = '<div class="empty">Нет дополнительных модулей</div>'; return; }
  el.innerHTML = draftModules.map((m, i) => '<div style="padding:12px; border:1px solid var(--border); border-radius:8px; background:var(--bg); display:flex; flex-direction:column; gap:8px;">'
    + '<div class="row" style="justify-content:space-between;">'
    + '<input type="text" style="flex:1;" value="' + esc(m.name) + '" oninput="updateMod(' + i + ',\'name\',this.value)" placeholder="Название модуля" />'
    + '<label class="check-row"><input type="checkbox" ' + (m.enabled ? 'checked' : '') + ' onchange="updateMod(' + i + ',\'enabled\',this.checked)" /> <span>Включён</span></label>'
    + '<button class="btn danger sm" type="button" onclick="delMod(' + i + ')">Удалить</button>'
    + '</div>'
    + '<label class="check-row"><input type="checkbox" ' + (m.required ? 'checked' : '') + ' onchange="updateMod(' + i + ',\'required\',this.checked)" /> <span>Обязательный для подключения</span></label>'
    + '<input type="text" value="' + esc(m.source || '') + '" oninput="updateMod(' + i + ',\'source\',this.value)" placeholder="URL .sgmodule (если текст ниже пустой)" />'
    + '<textarea oninput="updateMod(' + i + ',\'content\',this.value)" placeholder="[General]\nmtu = 1400\n\n[Rule]\nDOMAIN-SUFFIX,example.com,DIRECT">' + esc(m.content || '') + '</textarea>'
    + '</div>').join('');
}
function addModule() {
  draftModules.push({ id: 'mod-' + Date.now(), name: 'Новый модуль', content: '', enabled: true, priority: draftModules.length + 1, _unsaved: true });
  modulesLoaded = true;
  renderModules();
}
function updateMod(i, k, v) {
  if (draftModules[i]) draftModules[i][k] = v;
}
async function delMod(i) {
  if (i < 0 || i >= draftModules.length) return;
  const removed = draftModules.splice(i, 1)[0];
  renderModules();
  if (removed && !removed._unsaved) {
    if (!await saveModules()) {
      draftModules.splice(i, 0, removed);
      renderModules();
    }
  }
}

async function saveModules() {
  const modules = draftModules.map((m,i) => ({
    id:m.id, name:m.name, content:m.content || '', source:(m.source || '').trim(),
    enabled:!!m.enabled, required:!!m.required, priority:i+1
  }));
  try {
    const result = await api('/api/modules', 'POST', modules);
    draftModules = modules;
    renderModules();
    await loadState(false);
    toast(result.conf?.warnings?.length ? 'Модули сохранены с предупреждениями' : 'Модули сохранены');
    return true;
  } catch(e) { toast(e.message); return false; }
}

/* ---------- GENERAL CONFIG SAVE & VPN TOGGLE ---------- */
function confirmDisconnect(message, title='Отключить VPN и удалить сервер?', button='Отключить и удалить', choose=false) {
  const modal = document.getElementById('disconnectModal');
  const cancel = document.getElementById('disconnectCancel');
  const accept = document.getElementById('disconnectAccept');
  if (modal.classList.contains('open')) return Promise.resolve(false);
  document.getElementById('disconnectTitle').textContent = title;
  document.getElementById('disconnectMessage').textContent = message;
  const select = document.getElementById('finalChoice');
  select.style.display = choose ? 'block' : 'none';
  select.value = '';
  accept.textContent = button;
  accept.disabled = choose;
  select.onchange = () => { accept.disabled = !select.value; };
  const previous = document.activeElement;
  accept.className = button.includes('Удалить') || button.includes('удалить') ? 'btn danger' : 'btn accent';
  modal.classList.add('open');
  cancel.focus();
  return new Promise(resolve => {
    function finish(ok) {
      modal.classList.remove('open');
      cancel.onclick = accept.onclick = modal.onkeydown = null;
      previous?.focus();
      select.onchange = null;
      resolve(ok && choose ? select.value : ok);
    }
    cancel.onclick = () => finish(false);
    accept.onclick = () => finish(true);
    modal.onkeydown = e => {
      if (e.key === 'Escape') { e.preventDefault(); finish(false); }
      if (e.key === 'Tab') {
        e.preventDefault();
        const items = [select, cancel, accept].filter(el => el.style.display !== 'none' && !el.disabled);
        items[(items.indexOf(document.activeElement) + (e.shiftKey ? -1 : 1) + items.length) % items.length].focus();
      }
    };
  });
}

let pendingSave = Promise.resolve();
function saveSettings(section='general') {
  if (!inputsLoaded) return Promise.resolve(false);
  const values = collectConfig();
  const sections = {split_tunnel_mode:'split', split_tunnel_processes:'split', proxy_dns_servers:'dns', default_ping_mode:'ping'};
  const save = pendingSave.then(async () => {
    const cfg = {};
    for (const [key, value] of Object.entries(values)) {
      if ((sections[key] || 'general') === section && JSON.stringify(value) !== JSON.stringify(formBaseline[key])) cfg[key] = value;
    }
    if (!Object.keys(cfg).length) return true;
    await api('/api/config', 'POST', cfg);
    Object.assign(formBaseline, cfg);
    return true;
  });
  pendingSave = save.catch(() => {});
  return save;
}

function collectConfig() {
  const cfg = {};
  cfg.sub_refresh_hours = Math.max(0, parseInt(document.getElementById('subRefreshHours').value || '0', 10) || 0);
  cfg.conf_refresh_hours = Math.max(0, parseInt(document.getElementById('refreshHours').value || '0', 10) || 0);
  cfg.geo_refresh_hours = Math.max(0, parseInt(document.getElementById('geoRefreshHours').value || '0', 10) || 0);
  cfg.log_retention_days = Math.max(0, parseInt(document.getElementById('logRetentionDays').value || '0', 10) || 0);
  cfg.default_ping_mode = document.getElementById('pingMode').value || 'connect';
  cfg.proxy_dns_servers = document.getElementById('proxyDnsServers').value.split(/[\n,]+/).map(s=>s.trim()).filter(Boolean);
  cfg.allow_insecure_tls = document.getElementById('allowInsecureTls').checked;
  cfg.auto_start = document.getElementById('autoStart').checked;
  cfg.auto_connect = document.getElementById('autoConnect').checked;
  cfg.minimize_to_tray = document.getElementById('minimizeToTray').checked;
  cfg.auto_check_updates = document.getElementById('autoCheckUpdates').checked;
  cfg.update_check_interval = document.getElementById('updateCheckInterval').value || 'daily';
  cfg.split_tunnel_mode = document.getElementById('splitMode').value;
  cfg.split_tunnel_processes = document.getElementById('splitProcs').value.split(/[\n,]+/).map(s=>s.trim()).filter(Boolean);
  cfg.theme = document.getElementById('themeSelect').value || 'light';
  return cfg;
}

async function saveConfig(section='general') {
  try {
    if (!await saveSettings(section)) return;

    toast('Настройки сохранены');
    await loadState(false);
  } catch (e) {
    toast('Ошибка: ' + e.message);
    await loadState(true);
  }
}

async function toggleVPN() {
  await changeConnection(async () => {
    if (appState.status.state === 'connected') {
      await api('/api/stop', 'POST');
      toast('Отключено');
    } else {
      if (!await saveSettings()) return;
      await api('/api/start', 'POST');
      toast('Подключено');
    }
  });
}

async function copyDebugReport() {
  try {
    const res = await apiFetch('/api/debug-report');
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const txt = await res.text();
    await navigator.clipboard.writeText(txt);
    toast('Отчёт скопирован');
  } catch (e) { toast('Не удалось скопировать: ' + e.message); }
}

async function downloadDebugReport() {
  try {
    if (androidUI) {
      if (!androidPort) throw new Error('Нет связи с ядром');
      androidPort.postMessage('share-report');
      return;
    }
    const res = await apiFetch('/api/debug-report');
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'neeo-vpn-debug.txt';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  } catch (e) { toast('Не удалось скачать отчёт: ' + e.message); }
}

/* ---------- UNIFIED LOGS ---------- */
function setLogTab(tab) {
  activeLogTab = tab;
  document.getElementById('lTabProxy').classList.toggle('active', tab === 'proxy');
  document.getElementById('lTabConns').classList.toggle('active', tab === 'conns');
  document.getElementById('lTabDns').classList.toggle('active', tab === 'dns');
  document.getElementById('lTabSys').classList.toggle('active', tab === 'sys');
  renderLogFilterChips();
  renderActiveLogTab();
  refreshLiveView();
}

function renderLogFilterChips() {
  const el = document.getElementById('logFilterChips');
  if (activeLogTab === 'proxy' || activeLogTab === 'conns') {
    const opts = activeLogTab === 'proxy'
      ? [['ALL','Все'],['PROXY','PROXY'],['DIRECT','DIRECT'],['REJECT','REJECT'],['ERROR','Ошибки']]
      : [['ALL','Все'],['PROXY','PROXY'],['DIRECT','DIRECT']];
    el.innerHTML = opts.map(([k, label]) =>
      '<button class="f-chip ' + (routeFilter===k?'active':'') + '" onclick="routeFilter=\'' + k + '\';renderLogFilterChips();renderActiveLogTab();">' + label + '</button>'
    ).join('');
  } else if (activeLogTab === 'dns') {
    const opts = [['ALL','Все'],['RESOLVED','RESOLVED'],['CACHED','CACHED'],['ERROR','Ошибки']];
    el.innerHTML = opts.map(([k, label]) =>
      '<button class="f-chip ' + (dnsFilter===k?'active':'') + '" onclick="dnsFilter=\'' + k + '\';renderLogFilterChips();renderActiveLogTab();">' + label + '</button>'
    ).join('');
  } else {
    el.innerHTML = '';
  }
}

function routeTag(route, level) {
  if (level === 'ERROR') return '<span class="tag err">' + esc(route || 'ERR') + '</span>';
  const cls = route === 'DIRECT' ? 'direct' : (route === 'REJECT' ? 'reject' : 'proxy');
  return '<span class="tag ' + cls + '">' + esc(route || 'PROXY') + '</span>';
}

function renderActiveLogTab() {
  const q = (document.getElementById('logSearch').value || '').toLowerCase();
  const head = document.getElementById('logHead');
  const body = document.getElementById('logBody');

  if (activeLogTab === 'proxy') {
    head.innerHTML = '<tr><th style="width:76px;">Время</th><th style="width:88px;">Маршрут</th><th style="width:52px;">Прот.</th><th style="width:88px;">Outbound</th><th>Цель</th><th style="width:76px;">Задержка</th><th>Детали</th></tr>';
    const rows = (logsData.proxy || []).filter(e => {
      if (routeFilter === 'ERROR' && e.level !== 'ERROR') return false;
      else if (routeFilter !== 'ALL' && routeFilter !== 'ERROR' && e.route !== routeFilter) return false;
      if (q && !(e.target + ' ' + e.outbound + ' ' + e.detail).toLowerCase().includes(q)) return false;
      return true;
    }).slice(0, 250);
    body.innerHTML = rows.length ? rows.map(e =>
      '<tr><td class="mono">' + esc(e.time) + '</td><td>' + routeTag(e.route, e.level) + '</td><td class="mono">' + esc(e.protocol) + '</td><td class="mono">' + esc(e.outbound) + '</td><td class="selectable mono">' + esc(e.target) + '</td><td class="mono">' + esc(e.latency || '—') + '</td><td class="wrap" style="color:' + (e.level==='ERROR'?'var(--err-ink)':'var(--muted)') + ';">' + esc(e.level==='ERROR'?e.detail:'') + '</td></tr>'
    ).join('') : '<tr><td colspan="7" class="empty">Событий маршрутизации пока нет</td></tr>';
  } else if (activeLogTab === 'conns') {
    head.innerHTML = '<tr><th style="width:92px;">Маршрут</th><th>Процесс</th><th>Назначение</th><th>Правило</th><th style="width:130px;">Трафик</th></tr>';
    const list = (connsData.connections || []).filter(c => {
      const chain = (c.chains || []).join(' ').toLowerCase();
      const route = chain.includes('direct') ? 'DIRECT' : 'PROXY';
      if (routeFilter !== 'ALL' && routeFilter !== route) return false;
      const host = (c.metadata?.host || c.metadata?.destinationIP || '') + ':' + (c.metadata?.destinationPort || '');
      const proc = c.metadata?.processPath || c.metadata?.process || '';
      if (q && !(host + ' ' + proc + ' ' + (c.rule || '')).toLowerCase().includes(q)) return false;
      return true;
    });
    body.innerHTML = list.length ? list.map(c => {
      const chain = (c.chains || []).join(' ').toLowerCase();
      const route = chain.includes('direct') ? 'DIRECT' : 'PROXY';
      const host = (c.metadata?.host || c.metadata?.destinationIP || '—') + ':' + (c.metadata?.destinationPort || '');
      const proc = (c.metadata?.process || c.metadata?.processPath || '—').split(/[\\/]/).pop();
      return '<tr><td>' + routeTag(route, 'INFO') + '</td><td>' + esc(proc) + '</td><td class="selectable mono">' + esc(host) + '</td><td class="wrap mono">' + esc(c.rule || '') + ' ' + esc(c.rulePayload || '') + '</td><td class="mono">' + fmtBytes(c.download) + ' / ' + fmtBytes(c.upload) + '</td></tr>';
    }).join('') : '<tr><td colspan="5" class="empty">Нет активных соединений</td></tr>';
  } else if (activeLogTab === 'dns') {
    head.innerHTML = '<tr><th style="width:76px;">Время</th><th style="width:94px;">Статус</th><th style="width:68px;">Тип</th><th>Домен</th><th>Ответ</th><th style="width:76px;">Задержка</th></tr>';
    const rows = (logsData.dns || []).filter(e => {
      if (dnsFilter !== 'ALL' && e.status !== dnsFilter) return false;
      if (q && !(e.domain + ' ' + e.answer + ' ' + e.detail).toLowerCase().includes(q)) return false;
      return true;
    }).slice(0, 250);
    body.innerHTML = rows.length ? rows.map(e => {
      const cls = e.status === 'CACHED' ? 'direct' : (e.status === 'ERROR' ? 'err' : 'proxy');
      return '<tr><td class="mono">' + esc(e.time) + '</td><td><span class="tag ' + cls + '">' + esc(e.status) + '</span></td><td class="mono">' + esc(e.qtype || '—') + '</td><td class="selectable mono">' + esc(e.domain || e.detail) + '</td><td class="selectable mono" style="color:var(--accent-ink);">' + esc(e.answer || '—') + '</td><td class="mono">' + esc(e.latency || '—') + '</td></tr>';
    }).join('') : '<tr><td colspan="6" class="empty">DNS-запросов пока нет</td></tr>';
  } else {
    head.innerHTML = '<tr><th style="width:76px;">Время</th><th style="width:72px;">Уровень</th><th style="width:92px;">Источник</th><th>Сообщение</th></tr>';
    const rows = (logsData.system || []).filter(e => !q || (e.source + ' ' + e.message).toLowerCase().includes(q)).slice(0, 250);
    body.innerHTML = rows.length ? rows.map(e =>
      '<tr><td class="mono">' + esc(e.time) + '</td><td><span class="tag ' + (e.level==='ERROR'?'err':'') + '">' + esc(e.level) + '</span></td><td class="mono">' + esc(e.source) + '</td><td class="wrap selectable mono">' + esc(e.message) + '</td></tr>'
    ).join('') : '<tr><td colspan="4" class="empty">Системных событий пока нет</td></tr>';
  }
}

function togglePause() {
  paused = !paused;
  document.getElementById('pauseBtn').textContent = paused ? 'Продолжить' : 'Пауза';
  refreshLiveView();
}

let logCursor = '', logSeq = 0;
let liveEpoch = 0, liveBusy = false, liveQueued = false;
let hostVisible = !window.__NEEO_HIDDEN__, uiStarted = false, wasVisible = false;
function foreground() { return uiStarted && hostVisible && !document.hidden; }

async function clearLogs() {
  await api('/api/logs/clear', 'POST');
  logsData = { proxy: [], dns: [], system: [] };
  logCursor = ''; logSeq = 0;
  renderActiveLogTab();
  refreshLiveView();
}

function refreshLiveView() {
  ++liveEpoch;
  if (liveBusy) liveQueued = true;
  else pollLive();
}

function mergeLogs(delta) {
  let changed = delta.reset;
  for (const key of ['proxy', 'dns', 'system']) {
    const incoming = delta[key] || [];
    if (!delta.reset && !incoming.length && logsData[key].length === delta.counts[key]) continue;
    logsData[key] = incoming.concat(delta.reset ? [] : logsData[key]).slice(0, delta.counts[key]);
    changed = true;
  }
  logSeq = delta.seq;
  logCursor = delta.cursor;
  return changed;
}

async function pollLive() {
  if (!foreground() || paused || liveBusy) return;
  const epoch = liveEpoch;
  liveBusy = true;
  try {
    const inLogs = currentView === 'logs';
    const connections = inLogs && activeLogTab === 'conns';
    const detail = !inLogs ? null : connections ? '/api/connections'
      : '/api/logs?since=' + logSeq + '&cursor=' + logCursor;
    const [stats, data] = await Promise.all([api('/api/live').catch(() => null), detail ? api(detail).catch(() => null) : null]);
    if (!stats || epoch !== liveEpoch || !foreground()) return;
    if (data && connections) connsData = data;
    const counts = data?.counts || stats.logs;
    const values = {cntLogs: counts.proxy + counts.dns, lCntProxy: counts.proxy, lCntDns: counts.dns,
      lCntSys: counts.system, lCntConns: stats.count, mDown: fmtBytes(stats.downloadTotal),
      mUp: fmtBytes(stats.uploadTotal), mConns: stats.count};
    for (const [id, value] of Object.entries(values)) {
      const el = document.getElementById(id);
      if (el.textContent !== String(value)) el.textContent = value;
    }
    if (data && (connections || mergeLogs(data))) renderActiveLogTab();
  } catch (_) {
    // A transient service restart is retried by the next timer.
  } finally {
    liveBusy = false;
    if (liveQueued) { liveQueued = false; pollLive(); }
  }
}

function syncVisibility() {
  const visible = foreground();
  if (visible === wasVisible) return;
  wasVisible = visible;
  if (visible) loadState(!inputsLoaded, true).catch(() => {});
  refreshLiveView();
}
function setHostVisible(visible) {
  hostVisible = visible;
  syncVisibility();
}
function startUI() {
  if (uiStarted) return;
  uiStarted = true;
  renderLogFilterChips();
  document.addEventListener('visibilitychange', syncVisibility);
  syncVisibility();
  setInterval(pollLive, 1200);
  setInterval(() => {
    if (foreground() && !stateBusy) loadState(false).catch(() => {});
  }, 4000);
}

if (!androidUI) {
  startUI();
} else if (window === window.top) {
  // Only the native WebView posts a port with no source window. The token
  // arrives separately on that private port, never in the page URL or HTML.
  window.addEventListener('message', function bindCore(event) {
    if (!event.isTrusted || event.source !== null || event.data !== 'neeo-ui' || event.ports.length !== 1) return;
    const port = event.ports[0];
    port.onmessage = function receiveSession(message) {
      if (androidPort || !/^[0-9a-f]{64}$/.test(message.data)) return;
      window.removeEventListener('message', bindCore);
      port.onmessage = null;
      androidPort = port;
      _sessionToken = message.data;
      startUI();
    };
  });
}
</script>
</body>
</html>`
