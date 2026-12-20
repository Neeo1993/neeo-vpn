//go:build windows

package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
)

var (
	kernel32Win                  = syscall.NewLazyDLL("kernel32.dll")
	user32Win                    = syscall.NewLazyDLL("user32.dll")
	shell32Win                   = syscall.NewLazyDLL("shell32.dll")
	dwmapi                       = syscall.NewLazyDLL("dwmapi.dll")
	procGetModuleHandleW         = kernel32Win.NewProc("GetModuleHandleW")
	procGetUserDefaultUILanguage = kernel32Win.NewProc("GetUserDefaultUILanguage")
	procCreateMutexW             = kernel32Win.NewProc("CreateMutexW")
	procLoadImageW               = user32Win.NewProc("LoadImageW")
	procGetSystemMetrics         = user32Win.NewProc("GetSystemMetrics")
	procFindWindowW              = user32Win.NewProc("FindWindowW")
	procAllowSetForegroundWindow = user32Win.NewProc("AllowSetForegroundWindow")
	procSendMessageW             = user32Win.NewProc("SendMessageW")
	procShowWindow               = user32Win.NewProc("ShowWindow")
	procSetForegroundWindow      = user32Win.NewProc("SetForegroundWindow")
	procRegisterClassExW         = user32Win.NewProc("RegisterClassExW")
	procCreateWindowExW          = user32Win.NewProc("CreateWindowExW")
	procDefWindowProcW           = user32Win.NewProc("DefWindowProcW")
	procSetWindowLongPtrW        = user32Win.NewProc("SetWindowLongPtrW")
	procCallWindowProcW          = user32Win.NewProc("CallWindowProcW")
	procGetMessageW              = user32Win.NewProc("GetMessageW")
	procTranslateMessage         = user32Win.NewProc("TranslateMessage")
	procDispatchMessageW         = user32Win.NewProc("DispatchMessageW")
	procPostMessageW             = user32Win.NewProc("PostMessageW")
	procDestroyWindow            = user32Win.NewProc("DestroyWindow")
	procPostQuitMessage          = user32Win.NewProc("PostQuitMessage")
	procCreatePopupMenu          = user32Win.NewProc("CreatePopupMenu")
	procAppendMenuW              = user32Win.NewProc("AppendMenuW")
	procTrackPopupMenu           = user32Win.NewProc("TrackPopupMenu")
	procDestroyMenu              = user32Win.NewProc("DestroyMenu")
	procGetCursorPos             = user32Win.NewProc("GetCursorPos")
	procShellNotifyIconW         = shell32Win.NewProc("Shell_NotifyIconW")
	procDwmSetWindowAttribute    = dwmapi.NewProc("DwmSetWindowAttribute")
)

const (
	dwmwaUseImmersiveDarkMode = 20
	wmNull                    = 0x0000
	wmDestroy                 = 0x0002
	wmClose                   = 0x0010
	wmSetIcon                 = 0x0080
	wmCommand                 = 0x0111
	wmAppTray                 = 0x8000 + 101
	wmAppTrayUpdate           = 0x8000 + 102
	wmAppShowWindow           = 0x8000 + 103
	wmLButtonUp               = 0x0202

	trayHostClassName       = "NeeoVPNTrayHost"
	singleInstanceMutexName = `Local\NeeoVPNDesktopUI`
	winErrAlreadyExists     = 183
	asfwAny                 = ^uintptr(0)
	wmLButtonDbl            = 0x0203
	wmRButtonUp             = 0x0205

	iconSmall     = 0
	iconBig       = 1
	imageIcon     = 1
	lrDefaultSize = 0x00000040
	lrShared      = 0x00008000

	smCxSmIcon = 49
	smCySmIcon = 50

	swHide    = 0
	swShow    = 5
	swRestore = 9

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002
	nifMsg    = 0x00000001
	nifIcon   = 0x00000002
	nifTip    = 0x00000004

	mfString     = 0x00000000
	mfGrayed     = 0x00000001
	mfSeparator  = 0x00000800
	tpmLeftAlign = 0x0000
	tpmBottom    = 0x0020

	idTrayStatus = 2000
	idTrayShow   = 2001
	idTrayToggle = 2002
	idTrayAbout  = 2003
	idTrayExit   = 2004

	// Win32 icon resource IDs embedded in rsrc_windows_amd64.syso
	resIconApp     = 1
	resIconTrayOn  = 2
	resIconTrayOff = 3
)

// gwlpWndProc is -4 (GWLP_WNDPROC) as uintptr without constant overflow.
const gwlpWndProc = ^uintptr(3)

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             syscall.Handle
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            syscall.Handle
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uTimeoutOrVer    uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
}

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     syscall.Handle
	hIcon         syscall.Handle
	hCursor       syscall.Handle
	hbrBackground syscall.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       syscall.Handle
}

type winPoint struct {
	x, y int32
}

type winMsg struct {
	hwnd    syscall.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      winPoint
}

// desktopBackend abstracts talking either to the privileged Windows Service over Named Pipe
// or directly to an in-process Manager (standalone fallback mode).
type desktopBackend interface {
	GetStatusAndConfig() (engine.StatusSnapshot, UserConfig)
	StartVPN(ctx context.Context) error
	StopVPN() error
}

type localBackend struct {
	mgr *Manager
}

func (b *localBackend) GetStatusAndConfig() (engine.StatusSnapshot, UserConfig) {
	st, _, _ := b.mgr.Status()
	return st, b.mgr.GetConfig()
}

func (b *localBackend) StartVPN(ctx context.Context) error {
	_, err := b.mgr.Start(ctx)
	return err
}

func (b *localBackend) StopVPN() error {
	_, err := b.mgr.Stop()
	return err
}

type pipeBackend struct {
	client    *http.Client
	refreshMu sync.Mutex
	mu        sync.RWMutex
	st        engine.StatusSnapshot
	cfg       UserConfig
}

func newPipeBackend() *pipeBackend {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return DialServicePipe(ctx)
		},
	}
	return &pipeBackend{
		client: &http.Client{Transport: tr, Timeout: 10 * time.Second},
		cfg: UserConfig{
			Theme:          "light",
			MinimizeToTray: true,
		},
	}
}

func (b *pipeBackend) Refresh() (engine.StatusSnapshot, UserConfig, bool) {
	b.refreshMu.Lock()
	defer b.refreshMu.Unlock()
	resp, err := b.client.Get("http://neeo-service/api/tray")
	if err != nil {
		return b.GetStatusAndConfigWithOK(false)
	}
	defer resp.Body.Close()
	var payload struct {
		Status engine.StatusSnapshot `json:"status"`
		Config UserConfig            `json:"config"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil || resp.StatusCode != http.StatusOK {
		return b.GetStatusAndConfigWithOK(false)
	}
	b.mu.Lock()
	b.st = payload.Status
	b.cfg = payload.Config
	b.mu.Unlock()
	return payload.Status, payload.Config, true
}

func (b *pipeBackend) GetStatusAndConfigWithOK(ok bool) (engine.StatusSnapshot, UserConfig, bool) {
	st, cfg := b.GetStatusAndConfig()
	return st, cfg, ok
}

func (b *pipeBackend) GetStatusAndConfig() (engine.StatusSnapshot, UserConfig) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.st, b.cfg
}

func (b *pipeBackend) StartVPN(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://neeo-service/api/start", nil)
	if err != nil {
		return err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	b.Refresh()
	return nil
}

func (b *pipeBackend) AutoConnect(ctx context.Context) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://neeo-service/api/auto-connect", nil)
	if err != nil {
		return
	}
	resp, err := b.client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		b.Refresh()
	}
}

func (b *pipeBackend) StopVPN() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://neeo-service/api/stop", nil)
	if err != nil {
		return err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	b.Refresh()
	return nil
}

func acquireSingleInstanceMutex() (syscall.Handle, bool) {
	namePtr, err := syscall.UTF16PtrFromString(singleInstanceMutexName)
	if err != nil {
		return 0, false
	}
	h, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
	if h == 0 {
		return 0, false
	}
	if errno, ok := callErr.(syscall.Errno); ok && errno == winErrAlreadyExists {
		_ = syscall.CloseHandle(syscall.Handle(h))
		return 0, true
	}
	return syscall.Handle(h), false
}

func activateExistingDesktopWindow() {
	clsPtr, err := syscall.UTF16PtrFromString(trayHostClassName)
	if err != nil {
		return
	}
	_, _, _ = procAllowSetForegroundWindow.Call(asfwAny)
	// Retry briefly in case the primary instance is still finishing startup.
	for i := 0; i < 10; i++ {
		hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(clsPtr)), 0)
		if hwnd != 0 {
			_, _, _ = procPostMessageW.Call(hwnd, wmAppShowWindow, 0, 0)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// LaunchDesktopWindow starts the native Windows WebView2 window and dynamic status system tray.
// If mgr == nil, it runs in unprivileged Service Client mode proxying API calls over the protected
// Named Pipe to NeeoVPNService (no UAC required). If mgr != nil, it runs in standalone mode.
func LaunchDesktopWindow(ctx context.Context, mgr *Manager, startMinimized bool) error {
	hMutex, alreadyRunning := acquireSingleInstanceMutex()
	if alreadyRunning {
		if !startMinimized {
			activateExistingDesktopWindow()
		}
		return nil
	}
	if hMutex != 0 {
		defer syscall.CloseHandle(hMutex)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen local ui api: %w", err)
	}
	addr := ln.Addr().String()
	sessionToken := GenerateSessionToken()

	srvCtx, cancelSrv := context.WithCancel(ctx)
	defer cancelSrv()

	serviceMode := mgr == nil
	var backend desktopBackend
	var pipeB *pipeBackend
	var exitApp func()
	var onThemeChange func(theme string)

	if serviceMode {
		pipeB = newPipeBackend()
		pipeB.Refresh()
		backend = pipeB
		go func() {
			_ = serveServiceUIProxy(srvCtx, ln, pipeB, sessionToken, func(theme string) {
				if onThemeChange != nil {
					onThemeChange(theme)
				}
			}, func() {
				if exitApp != nil {
					exitApp()
				}
			})
		}()
	} else {
		backend = &localBackend{mgr: mgr}
		go func() {
			_ = ServeOnListenerWithOptions(srvCtx, mgr, ln, ServeOptions{
				AuthToken:    sessionToken,
				ExpectedHost: addr,
			})
		}()
	}

	wvDataDir := userWebViewDataDir(mgr)
	_ = os.MkdirAll(wvDataDir, 0o755)

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: !startMinimized,
		DataPath:  wvDataDir,
		WindowOptions: webview2.WindowOptions{
			Title:  "Neeo VPN",
			Width:  1160,
			Height: 760,
			Center: true,
		},
	})
	if w == nil {
		tryOpenBrowser("http://" + addr + "/?token=" + sessionToken)
		<-ctx.Done()
		_ = backend.StopVPN()
		return nil
	}
	defer w.Destroy()

	hwnd := uintptr(w.Window())
	hIconApp := loadEmbeddedIcon(resIconApp, 0, 0, lrDefaultSize|lrShared)
	hIconTrayOn := loadTrayStatusIcon(resIconTrayOn, hIconApp)
	hIconTrayOff := loadTrayStatusIcon(resIconTrayOff, hIconApp)

	var forceExit atomic.Bool
	var origWndProc uintptr
	// Keep callback referenced for the lifetime of LaunchDesktopWindow so GC never frees it.
	var closeInterceptCB uintptr

	_, initCfg := backend.GetStatusAndConfig()
	if hwnd != 0 {
		applyTitlebarTheme(hwnd, initCfg.Theme)
		if hIconApp != 0 {
			_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconBig, uintptr(hIconApp))
			_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconSmall, uintptr(hIconApp))
		}

		closeInterceptCB = syscall.NewCallback(func(h syscall.Handle, msg uint32, wParam, lParam uintptr) uintptr {
			if msg == 0x0018 { // WM_SHOWWINDOW, including explicit tray hide/restore.
				visible := wParam != 0
				w.Dispatch(func() { w.Eval(fmt.Sprintf("if(typeof setHostVisible==='function')setHostVisible(%t)", visible)) })
			}
			if msg == wmClose && !forceExit.Load() {
				_, cfg := backend.GetStatusAndConfig()
				if cfg.MinimizeToTray {
					_, _, _ = procShowWindow.Call(uintptr(h), swHide)
					return 0
				}
			}
			ret, _, _ := procCallWindowProcW.Call(origWndProc, uintptr(h), uintptr(msg), wParam, lParam)
			return ret
		})
		origWndProc, _, _ = procSetWindowLongPtrW.Call(hwnd, gwlpWndProc, closeInterceptCB)
	}

	onThemeChange = func(theme string) {
		if hwnd != 0 {
			w.Dispatch(func() {
				applyTitlebarTheme(hwnd, theme)
			})
		}
	}

	exitApp = func() {
		forceExit.Store(true)
		w.Dispatch(func() { w.Terminate() })
	}

	openAbout := func() {
		w.Dispatch(func() {
			w.Eval("if (typeof openAboutModal === 'function') openAboutModal();")
		})
	}

	updateTray, stopTray := startTrayIcon(syscall.Handle(hwnd), backend, hIconTrayOn, hIconTrayOff, openAbout, exitApp)
	defer stopTray()

	if !serviceMode {
		mgr.SetThemeCallback(onThemeChange)
		mgr.SetExitCallback(exitApp)
		mgr.SetStatusCallback(func(_ engine.StatusSnapshot, _ UserConfig) {
			updateTray()
		})
		go func() {
			_, _ = mgr.AutoConnectIfEnabled(context.Background())
		}()
	} else {
		go func() {
			acCtx, acCancel := context.WithTimeout(srvCtx, 20*time.Second)
			defer acCancel()
			pipeB.AutoConnect(acCtx)
			updateTray()
		}()
		// Poll Windows Service state over Named Pipe to keep tray icon, tooltip, and titlebar theme in sync.
		go func() {
			lastTheme := initCfg.Theme
			ticker := time.NewTicker(1500 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-srvCtx.Done():
					return
				case <-ticker.C:
					_, cfg, ok := pipeB.Refresh()
					if ok {
						updateTray()
						if cfg.Theme != "" && cfg.Theme != lastTheme {
							lastTheme = cfg.Theme
							onThemeChange(cfg.Theme)
						}
					}
				}
			}
		}()
	}
	updateTray()

	w.Init(fmt.Sprintf("window.__NEEO_TOKEN__=%q;window.__NEEO_HIDDEN__=%t;", sessionToken, startMinimized))
	w.SetSize(1160, 760, webview2.HintNone)
	w.SetSize(920, 620, webview2.HintMin)
	w.Navigate("http://" + addr)

	if startMinimized && hwnd != 0 {
		_, _, _ = procShowWindow.Call(hwnd, swHide)
	}

	go func() {
		<-ctx.Done()
		forceExit.Store(true)
		w.Dispatch(func() { w.Terminate() })
	}()

	w.Run()
	_ = closeInterceptCB
	cancelSrv()
	_ = backend.StopVPN()
	return nil
}

func userWebViewDataDir(mgr *Manager) string {
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		return filepath.Join(localAppData, "NeeoVPN", "webview2")
	}
	if mgr != nil {
		return filepath.Join(mgr.DataDir(), "webview2")
	}
	return filepath.Join(os.TempDir(), "neeo-vpn-webview2")
}

// serveServiceUIProxy serves the embedded Web UI locally on 127.0.0.1:0 and forwards all /api/*
// calls over the protected Named Pipe to NeeoVPNService, handling user-session actions
// (/api/open-url and HKCU autostart) locally in the user's interactive session.
func serveServiceUIProxy(ctx context.Context, ln net.Listener, pipeB *pipeBackend, sessionToken string, onTheme func(string), onExit func()) error {
	targetURL, _ := url.Parse("http://neeo-service")
	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	proxy.Transport = &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return DialServicePipe(ctx)
		},
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		writeJSON(w, http.StatusBadGateway, map[string]string{
			"error": "Служба NeeoVPNService недоступна: " + err.Error(),
		})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		setUISecurityHeaders(w)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(desktopAppHTML))
	})
	mux.HandleFunc("/assets/logo-mark.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(embeddedLogoMarkPNG)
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
		tryOpenBrowser(u)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			proxy.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		// Defer user-session side effects until the service accepts the save.
		// In particular, HTTP 409 is only a request to confirm disconnection.
		settingsProxy := *proxy
		settingsProxy.ModifyResponse = func(resp *http.Response) error {
			if resp.StatusCode != http.StatusOK {
				return nil
			}
			var cfg settingsPatch
			if err := json.Unmarshal(body, &cfg); err != nil {
				return err
			}
			if cfg.AutoStart != nil {
				if err := ApplyAutoStart(*cfg.AutoStart); err != nil {
					return err
				}
			}
			if onTheme != nil && cfg.Theme != nil && *cfg.Theme != "" {
				onTheme(*cfg.Theme)
			}
			return nil
		}
		settingsProxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		settingsProxy.ServeHTTP(w, r)
		go pipeB.Refresh()
	})
	mux.HandleFunc("/api/updates/apply", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://neeo-service/api/updates/apply", nil)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		updateClient := &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return DialServicePipe(ctx)
				},
			},
			Timeout: 6 * time.Minute,
		}
		resp, err := updateClient.Do(req)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		defer resp.Body.Close()
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(respBody)
		if resp.StatusCode == http.StatusOK && onExit != nil {
			// Exit user UI cleanly so the elevated updater can replace neeo-vpn.exe and relaunch it.
			go func() {
				time.Sleep(350 * time.Millisecond)
				onExit()
			}()
		}
	})
	mux.Handle("/api/", proxy)

	srv := &http.Server{
		Handler: apiAuthMiddleware(mux, ServeOptions{
			AuthToken:    sessionToken,
			ExpectedHost: ln.Addr().String(),
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()
	err := srv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func loadEmbeddedIcon(resID uintptr, cx, cy, flags uintptr) syscall.Handle {
	hInst, _, _ := procGetModuleHandleW.Call(0)
	hIcon, _, _ := procLoadImageW.Call(hInst, resID, imageIcon, cx, cy, flags)
	return syscall.Handle(hIcon)
}

func loadTrayStatusIcon(resID uintptr, fallback syscall.Handle) syscall.Handle {
	cx, _, _ := procGetSystemMetrics.Call(smCxSmIcon)
	cy, _, _ := procGetSystemMetrics.Call(smCySmIcon)
	if cx == 0 || cy == 0 {
		cx, cy = 16, 16
	}
	h := loadEmbeddedIcon(resID, cx, cy, lrShared)
	if h == 0 {
		return fallback
	}
	return h
}

func applyTitlebarTheme(hwnd uintptr, theme string) {
	dark := int32(0) // default light
	if theme == "dark" {
		dark = 1
	}
	_, _, _ = procDwmSetWindowAttribute.Call(
		hwnd,
		dwmwaUseImmersiveDarkMode,
		uintptr(unsafe.Pointer(&dark)),
		unsafe.Sizeof(dark),
	)
}

func isEnglishUI(lang string) bool {
	switch normalizeLanguage(lang) {
	case "en":
		return true
	case "ru":
		return false
	default:
		langID, _, _ := procGetUserDefaultUILanguage.Call()
		if langID == 0 {
			return false
		}
		return (langID & 0x3ff) != 0x19 // LANG_RUSSIAN
	}
}

func formatTrayTooltip(st engine.StatusSnapshot, cfg UserConfig, busy bool) string {
	en := isEnglishUI(cfg.Language)
	if st.RoutingMode == "antidpi" {
		if busy {
			return "Neeo VPN · AntiDPI …"
		}
		if en {
			if st.State == engine.StateConnected {
				return "AntiDPI · On"
			}
			if st.State == engine.StateError {
				return "AntiDPI · Error"
			}
			return "AntiDPI · Off"
		}
		if st.State == engine.StateConnected {
			return "AntiDPI · Включён"
		}
		if st.State == engine.StateError {
			return "AntiDPI · Ошибка"
		}
		return "AntiDPI · Выключен"
	}
	node := strings.TrimSpace(st.ActiveNodeName)
	if node == "" {
		node = strings.TrimSpace(cfg.ActiveNodeName)
	}
	routeLbl := ActiveRouteLabel(st, cfg)

	if en {
		switch {
		case busy:
			return "Neeo VPN — Switching..."
		case st.State == engine.StateConnected:
			if node != "" {
				return fmt.Sprintf("Neeo VPN — Connected\n%s · %s", node, routeLbl)
			}
			return fmt.Sprintf("Neeo VPN — Connected (%s)", routeLbl)
		case st.State == engine.StateError:
			return fmt.Sprintf("Neeo VPN — Error (%s)", routeLbl)
		default:
			if node != "" {
				return fmt.Sprintf("Neeo VPN — Disconnected · %s\nServer: %s", routeLbl, node)
			}
			return fmt.Sprintf("Neeo VPN — Disconnected · %s", routeLbl)
		}
	}

	switch {
	case busy:
		return "Neeo VPN — Переключение..."
	case st.State == engine.StateConnected:
		if node != "" {
			return fmt.Sprintf("Neeo VPN — Подключено\n%s · %s", node, routeLbl)
		}
		return fmt.Sprintf("Neeo VPN — Подключено (%s)", routeLbl)
	case st.State == engine.StateError:
		return fmt.Sprintf("Neeo VPN — Ошибка (%s)", routeLbl)
	default:
		if node != "" {
			return fmt.Sprintf("Neeo VPN — Отключено · %s\nСервер: %s", routeLbl, node)
		}
		return fmt.Sprintf("Neeo VPN — Отключено · %s", routeLbl)
	}
}

func setNotifyTip(nid *notifyIconDataW, tip string) {
	for i := range nid.szTip {
		nid.szTip[i] = 0
	}
	u16, err := syscall.UTF16FromString(tip)
	if err != nil {
		return
	}
	maxLen := len(nid.szTip) - 1
	if len(u16) > maxLen {
		u16 = u16[:maxLen]
	}
	copy(nid.szTip[:], u16)
}

func startTrayIcon(mainHwnd syscall.Handle, backend desktopBackend, hIconOn, hIconOff syscall.Handle, onAbout func(), onExit func()) (updateFn func(), stopFn func()) {
	if (hIconOn == 0 && hIconOff == 0) || mainHwnd == 0 {
		return func() {}, func() {}
	}
	ready := make(chan syscall.Handle, 1)
	var trayBusy atomic.Bool

	go func() {
		runtime.LockOSThread()
		hInstPtr, _, _ := procGetModuleHandleW.Call(0)
		hInst := syscall.Handle(hInstPtr)
		clsName, _ := syscall.UTF16PtrFromString(trayHostClassName)

		var trayHwnd syscall.Handle
		var nid notifyIconDataW

		syncTrayVisuals := func() {
			st, cfg := backend.GetStatusAndConfig()
			busy := trayBusy.Load()
			if st.State == engine.StateConnected {
				nid.hIcon = hIconOn
			} else {
				nid.hIcon = hIconOff
			}
			nid.uFlags = nifIcon | nifTip
			setNotifyTip(&nid, formatTrayTooltip(st, cfg, busy))
			_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
		}

		showMainWindow := func() {
			_, _, _ = procShowWindow.Call(uintptr(mainHwnd), swShow)
			_, _, _ = procShowWindow.Call(uintptr(mainHwnd), swRestore)
			_, _, _ = procSetForegroundWindow.Call(uintptr(mainHwnd))
		}

		wndProc := syscall.NewCallback(func(hwnd syscall.Handle, msg uint32, wParam, lParam uintptr) uintptr {
			switch msg {
			case wmAppShowWindow:
				showMainWindow()
				return 0
			case wmAppTrayUpdate:
				syncTrayVisuals()
				return 0
			case wmAppTray:
				switch uint32(lParam) {
				case wmLButtonUp, wmLButtonDbl:
					showMainWindow()
				case wmRButtonUp:
					st, cfg := backend.GetStatusAndConfig()
					busy := trayBusy.Load()
					mode := strings.ToUpper(effectiveRoutingMode(st, cfg))
					if mode == "" {
						mode = "CONFIG"
					}

					en := isEnglishUI(cfg.Language)
					statusLabel := "Статус: Отключено"
					toggleLabel := "Подключить VPN"
					showLabel := "Открыть Neeo VPN"
					aboutLabel := "О программе"
					exitLabel := "Выход"
					toggleFlags := uintptr(mfString)
					if en {
						statusLabel = "Status: Disconnected"
						toggleLabel = "Connect VPN"
						showLabel = "Open Neeo VPN"
						aboutLabel = "About"
						exitLabel = "Exit"
						if busy {
							statusLabel = "Status: Switching..."
							toggleLabel = "Switching..."
							toggleFlags = mfString | mfGrayed
						} else if st.State == engine.StateConnected {
							statusLabel = fmt.Sprintf("Connected (%s)", mode)
							toggleLabel = "Disconnect VPN"
						} else if st.State == engine.StateError {
							statusLabel = "Status: Error"
							toggleLabel = "Retry connection"
						}
					} else if busy {
						statusLabel = "Статус: Переключение..."
						toggleLabel = "Переключение..."
						toggleFlags = mfString | mfGrayed
					} else if st.State == engine.StateConnected {
						statusLabel = fmt.Sprintf("Подключено (%s)", mode)
						toggleLabel = "Отключить VPN"
					} else if st.State == engine.StateError {
						statusLabel = "Статус: Ошибка"
						toggleLabel = "Повторить подключение"
					}

					if st.RoutingMode == "antidpi" {
						toggleLabel = strings.Replace(toggleLabel, "VPN", "AntiDPI", 1)
						statusLabel = formatTrayTooltip(st, cfg, busy)
					}
					menu, _, _ := procCreatePopupMenu.Call()
					sStatus, _ := syscall.UTF16PtrFromString(statusLabel)
					sToggle, _ := syscall.UTF16PtrFromString(toggleLabel)
					sShow, _ := syscall.UTF16PtrFromString(showLabel)
					sAbout, _ := syscall.UTF16PtrFromString(aboutLabel)
					sExit, _ := syscall.UTF16PtrFromString(exitLabel)

					_, _, _ = procAppendMenuW.Call(menu, mfString|mfGrayed, idTrayStatus, uintptr(unsafe.Pointer(sStatus)))
					_, _, _ = procAppendMenuW.Call(menu, mfSeparator, 0, 0)
					_, _, _ = procAppendMenuW.Call(menu, toggleFlags, idTrayToggle, uintptr(unsafe.Pointer(sToggle)))
					_, _, _ = procAppendMenuW.Call(menu, mfString, idTrayShow, uintptr(unsafe.Pointer(sShow)))
					_, _, _ = procAppendMenuW.Call(menu, mfString, idTrayAbout, uintptr(unsafe.Pointer(sAbout)))
					_, _, _ = procAppendMenuW.Call(menu, mfSeparator, 0, 0)
					_, _, _ = procAppendMenuW.Call(menu, mfString, idTrayExit, uintptr(unsafe.Pointer(sExit)))

					var pt winPoint
					_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
					_, _, _ = procSetForegroundWindow.Call(uintptr(hwnd))
					_, _, _ = procTrackPopupMenu.Call(menu, tpmLeftAlign|tpmBottom, uintptr(pt.x), uintptr(pt.y), 0, uintptr(hwnd), 0)
					_, _, _ = procPostMessageW.Call(uintptr(hwnd), wmNull, 0, 0)
					_, _, _ = procDestroyMenu.Call(menu)
				}
				return 0
			case wmCommand:
				switch uint16(wParam & 0xFFFF) {
				case idTrayShow:
					showMainWindow()
				case idTrayAbout:
					showMainWindow()
					if onAbout != nil {
						onAbout()
					}
				case idTrayToggle:
					if trayBusy.CompareAndSwap(false, true) {
						syncTrayVisuals()
						go func() {
							defer func() {
								trayBusy.Store(false)
								if trayHwnd != 0 {
									_, _, _ = procPostMessageW.Call(uintptr(trayHwnd), wmAppTrayUpdate, 0, 0)
								}
							}()
							st, _ := backend.GetStatusAndConfig()
							if st.State == engine.StateConnected {
								_ = backend.StopVPN()
							} else {
								_ = backend.StartVPN(context.Background())
							}
						}()
					}
				case idTrayExit:
					if onExit != nil {
						onExit()
					}
				}
				return 0
			case wmDestroy:
				_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
				_, _, _ = procPostQuitMessage.Call(0)
				return 0
			}
			ret, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(msg), wParam, lParam)
			return ret
		})

		wc := wndClassExW{
			cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			lpfnWndProc:   wndProc,
			hInstance:     hInst,
			lpszClassName: clsName,
		}
		_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

		hwndPtr, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(clsName)), 0, 0, 0, 0, 0, 0, 0, 0, uintptr(hInst), 0)
		trayHwnd = syscall.Handle(hwndPtr)

		st, cfg := backend.GetStatusAndConfig()
		initIcon := hIconOff
		if st.State == engine.StateConnected {
			initIcon = hIconOn
		}

		nid = notifyIconDataW{
			cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
			hWnd:             trayHwnd,
			uID:              1,
			uFlags:           nifMsg | nifIcon | nifTip,
			uCallbackMessage: wmAppTray,
			hIcon:            initIcon,
		}
		setNotifyTip(&nid, formatTrayTooltip(st, cfg, false))
		_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))

		ready <- trayHwnd

		var m winMsg
		for {
			ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(ret) <= 0 {
				break
			}
			_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()

	trayHwnd := <-ready
	updateFn = func() {
		if trayHwnd != 0 {
			_, _, _ = procPostMessageW.Call(uintptr(trayHwnd), wmAppTrayUpdate, 0, 0)
		}
	}
	stopFn = func() {
		if trayHwnd != 0 {
			_, _, _ = procPostMessageW.Call(uintptr(trayHwnd), wmDestroy, 0, 0)
		}
	}
	return updateFn, stopFn
}
