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
	"strings"
	"time"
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

func setUISecurityHeaders(w http.ResponseWriter) {
	// The UI contains inline styles and event handlers. No frames, external
	// scripts, forms or connections outside the current core are needed.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func uiPage(android, tv bool) http.HandlerFunc {
	page := desktopAppHTML
	if android {
		attrs := "data-android"
		if tv {
			attrs += " data-tv"
			page = strings.Replace(page,
				`<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />`,
				`<meta name="viewport" content="width=1080" />`, 1)
		}
		page = strings.Replace(page, "<html ", "<html "+attrs+" ", 1)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			if android {
				http.NotFound(w, r)
				return
			}
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if android {
			if r.URL.RequestURI() != "/" {
				http.NotFound(w, r)
				return
			}
		} else if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		setUISecurityHeaders(w)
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
	android := mgr.IsAndroid()
	if android {
		opts.ExactHost = true
	}
	return apiAuthMiddleware(uiMux(mgr, android), opts)
}

func uiMux(mgr *Manager, android bool) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", uiPage(android, android && mgr.IsAndroidTV()))

	mux.HandleFunc("/assets/logo-mark.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(embeddedLogoMarkPNG)
	})

	mux.HandleFunc("/api/antidpi", mgr.serveAntiDPI)
	if !android {
		mux.HandleFunc("/api/antidpi/diagnostics", mgr.serveDiagnostics)
	}
	mux.HandleFunc("/api/tray", mgr.serveTray)
	mux.HandleFunc("/api/live", mgr.serveLive)
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query(); q.Get("compact") == "1" {
			mgr.serveState(w, q)
			return
		}
		st, warnings, lastRefresh := mgr.Status()
		cfg, nodes := mgr.uiSnapshot()
		var nodesOut any = nodes
		plat := runtime.GOOS
		if mgr.IsAndroid() {
			plat = "android"
			// Keep subscription URLs and raw node credentials out of the Android WebView.
			cfg.SubscriptionURLs, cfg.ManualNodeURIs = nil, nil
			nodesOut = compactServerRows(nodes)
		}
		update := mgr.GetUpdateInfo()
		resp := map[string]any{
			"version":              AppVersion,
			"platform":             plat,
			"battery_unrestricted": mgr.IsAndroidBatteryUnrestricted(),
			"update":               update,
			"status":               st,
			"warnings":             warnings,
			"last_refresh":         lastRefresh,
			"config":               cfg,
			"nodes":                nodesOut,
			"conf":                 mgr.inspectConf(cfg, ""),
			"data_dir":             mgr.DataDir(),
		}
		if mgr.dpi != nil {
			resp["antidpi"] = mgr.dpi.State()
		}
		addStatusProblem(resp, st.LastError)
		addUpdateProblem(resp, update)
		writeJSON(w, http.StatusOK, resp)
	})

	registerConnectionAPI(mux, mgr)
	registerRoutingAPI(mux, mgr)
	registerSubscriptionsAPI(mux, mgr)
	registerDiagnosticsAPI(mux, mgr)
	registerSettingsAPI(mux, mgr)
	if android {
		registerPairingAPI(mux, mgr)
	} else {
		mux.HandleFunc("/api/android/pair", http.NotFound)
	}
	registerUpdatesAPI(mux, mgr)

	return mux
}

func tooLarge(w http.ResponseWriter) {
	writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "Превышен допустимый размер данных. Уменьшите размер запроса или текста набора правил (до 8 МиБ)."})
}

func writeRouteError(w http.ResponseWriter, err error, body map[string]any) {
	writeOperationError(w, "configuration", err, body)
}

func writeOperationError(w http.ResponseWriter, operation string, err error, body map[string]any) {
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
	} else if issue := diagnose(err, operation); issue != nil {
		body["problem"] = issue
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
