//go:build windows

package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2"
	"github.com/neeo-vpn/neeo-vpn/installer/windows/winutil"
	"golang.org/x/sys/windows"
)

const appVersion = "0.9.5"

//go:embed logo_mark.png
var embeddedLogoMarkPNG []byte

var (
	kernel32                     = syscall.NewLazyDLL("kernel32.dll")
	user32                       = syscall.NewLazyDLL("user32.dll")
	shell32                      = syscall.NewLazyDLL("shell32.dll")
	ole32                        = syscall.NewLazyDLL("ole32.dll")
	procGetModuleHandleW         = kernel32.NewProc("GetModuleHandleW")
	procGetUserDefaultUILanguage = kernel32.NewProc("GetUserDefaultUILanguage")
	procLoadImageW               = user32.NewProc("LoadImageW")
	procSendMessageW             = user32.NewProc("SendMessageW")
	procMessageBoxW              = user32.NewProc("MessageBoxW")
	procSHChangeNotify           = shell32.NewProc("SHChangeNotify")
	procCoInitializeEx           = ole32.NewProc("CoInitializeEx")
	procCoUninitialize           = ole32.NewProc("CoUninitialize")
)

const (
	mbOK              = 0x00000000
	mbYesNo           = 0x00000004
	mbIconError       = 0x00000010
	mbIconQuestion    = 0x00000020
	mbIconInformation = 0x00000040
	idYes             = 6

	wmSetIcon     = 0x0080
	iconSmall     = 0
	iconBig       = 1
	imageIcon     = 1
	lrDefaultSize = 0x00000040
	lrShared      = 0x00008000
)

func main() {
	runtime.LockOSThread()
	if hr, _, _ := procCoInitializeEx.Call(0, 0x2); hr == 0 || hr == 1 {
		defer procCoUninitialize.Call()
	}

	silent, removeDataArg := parseArgs()
	exePath, err := os.Executable()
	if err != nil {
		showMessageBox(0, "Удаление Neeo VPN", "Не удалось определить папку установки: "+err.Error(), mbOK|mbIconError)
		os.Exit(1)
	}
	installDir := filepath.Dir(exePath)

	if silent {
		if err := performUninstall(installDir, exePath, removeDataArg); err != nil {
			os.Exit(1)
		}
		return
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		runFallbackDialog(installDir, exePath)
		return
	}
	defer ln.Close()

	tokenBuf := make([]byte, 32)
	if _, err := rand.Read(tokenBuf); err != nil {
		runFallbackDialog(installDir, exePath)
		return
	}
	sessionToken := hex.EncodeToString(tokenBuf)
	expectedHost := ln.Addr().String()
	expectedOrigin := "http://" + expectedHost

	var ownerHWND syscall.Handle
	var wv webview2.WebView
	var stateMu sync.Mutex
	var uninstallDone bool

	guard := func(method string, next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if r.Method != method {
				writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
				return
			}
			if r.Host != expectedHost {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden host"})
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" && origin != expectedOrigin {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden origin"})
				return
			}
			tok := r.Header.Get("X-Neeo-Token")
			if len(tok) != len(sessionToken) || subtle.ConstantTimeCompare([]byte(tok), []byte(sessionToken)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
				return
			}
			next(w, r)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" || r.Host != expectedHost {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		_, _ = w.Write([]byte(uninstallerHTML))
	})
	mux.HandleFunc("/assets/logo-mark.png", func(w http.ResponseWriter, r *http.Request) {
		if r.Host != expectedHost {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(embeddedLogoMarkPNG)
	})
	mux.HandleFunc("/api/info", guard(http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"dir":     installDir,
			"version": appVersion,
		})
	}))
	mux.HandleFunc("/api/uninstall", guard(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		stateMu.Lock()
		defer stateMu.Unlock()
		if uninstallDone {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "удаление уже выполнено"})
			return
		}

		var req struct {
			RemoveData bool `json:"remove_data"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "некорректный запрос: " + err.Error()})
			return
		}
		if err := performUninstall(installDir, exePath, req.RemoveData); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		uninstallDone = true
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/api/close", guard(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		if wv != nil {
			wv.Dispatch(func() { wv.Terminate() })
		}
	}))

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()

	enUI := isEnglishWindowsUI()
	winTitle := "Удаление Neeo VPN"
	if enUI {
		winTitle = "Uninstall Neeo VPN"
	}
	dataDir := filepath.Join(os.TempDir(), "neeo-vpn-uninstall-wv2")
	wv = webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  dataDir,
		WindowOptions: webview2.WindowOptions{
			Title:  winTitle,
			Width:  520,
			Height: 330,
			Center: true,
		},
	})
	if wv == nil {
		runFallbackDialog(installDir, exePath)
		return
	}
	defer wv.Destroy()

	ownerHWND = syscall.Handle(wv.Window())
	if ownerHWND != 0 {
		hInst, _, _ := procGetModuleHandleW.Call(0)
		hIcon, _, _ := procLoadImageW.Call(hInst, 1, imageIcon, 0, 0, lrDefaultSize|lrShared)
		if hIcon != 0 {
			_, _, _ = procSendMessageW.Call(uintptr(ownerHWND), wmSetIcon, iconBig, hIcon)
			_, _, _ = procSendMessageW.Call(uintptr(ownerHWND), wmSetIcon, iconSmall, hIcon)
		}
	}

	uiLang := "ru"
	if enUI {
		uiLang = "en"
	}
	wv.Init(fmt.Sprintf("window.__NEEO_TOKEN__=%q;window.__NEEO_LANG__=%q;", sessionToken, uiLang))
	wv.SetSize(520, 330, webview2.HintFixed)
	wv.Navigate("http://" + ln.Addr().String())
	wv.Run()
}

func isEnglishWindowsUI() bool {
	langID, _, _ := procGetUserDefaultUILanguage.Call()
	return langID != 0 && (langID&0x3ff) != 0x19
}

func runFallbackDialog(installDir, exePath string) {
	en := isEnglishWindowsUI()
	title := "Удаление Neeo VPN"
	msg := fmt.Sprintf("Удалить Neeo VPN из папки:\n%s?", installDir)
	errPrefix := "Ошибка удаления:\n"
	doneMsg := "Neeo VPN удалён."
	if en {
		title = "Uninstall Neeo VPN"
		msg = fmt.Sprintf("Uninstall Neeo VPN from:\n%s?", installDir)
		errPrefix = "Uninstall error:\n"
		doneMsg = "Neeo VPN has been uninstalled."
	}
	if showMessageBox(0, title, msg, mbYesNo|mbIconQuestion) != idYes {
		return
	}
	if err := performUninstall(installDir, exePath, false); err != nil {
		showMessageBox(0, title, errPrefix+err.Error(), mbOK|mbIconError)
		return
	}
	showMessageBox(0, title, doneMsg, mbOK|mbIconInformation)
}

func removeWithRetry(path string) error {
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		err = os.Remove(path)
		if err == nil || os.IsNotExist(err) {
			return nil
		}
		if attempt < 4 {
			time.Sleep(250 * time.Millisecond)
		}
	}
	return err
}

func performUninstall(installDir, selfExe string, removeData bool) error {
	lock, err := windows.CreateMutex(nil, false, mustUTF16Ptr(`Global\NeeoVPNInstall`))
	if err != nil {
		if lock != 0 {
			_ = windows.CloseHandle(lock)
		}
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return errors.New("уже выполняется установка или обновление Neeo VPN")
		}
		return fmt.Errorf("блокировка удаления Neeo: %w", err)
	}
	defer windows.CloseHandle(lock)

	// 1. Stop and uninstall NeeoVPNService + terminate UI/AntiDPI helpers in installDir via pure Win32 APIs (zero sc/taskkill/schtasks)
	if err := winutil.UninstallService(); err != nil {
		return fmt.Errorf("удаление службы: %w", err)
	}
	winutil.TerminateProcessesByPath(filepath.Join(installDir, "neeo-vpn.exe"))
	winutil.TerminateProcessesByPath(filepath.Join(installDir, "winws2.exe"))
	for i := 0; i < 58; i++ {
		winutil.TerminateProcessesByPath(filepath.Join(installDir, fmt.Sprintf("neeo-probe-%d.exe", i)))
	}
	time.Sleep(400 * time.Millisecond)

	// 2. Remove HKCU\...\Run autostart and Apps & Features registry entries via Win32 Registry API
	_ = winutil.SetAutoStart("", false)
	winutil.UnregisterUninstall()

	// 3. Remove Desktop & Start Menu shortcuts via SHGetKnownFolderPath (zero powershell)
	if desk := winutil.DesktopDir(); desk != "" {
		_ = os.Remove(filepath.Join(desk, "Neeo VPN.lnk"))
	}
	if sm := winutil.StartMenuProgramsDir(); sm != "" {
		_ = os.RemoveAll(filepath.Join(sm, "Neeo VPN"))
	}
	if userSM := winutil.UserStartMenuProgramsDir(); userSM != "" {
		_ = os.RemoveAll(filepath.Join(userSM, "Neeo VPN"))
	}

	// 4. Remove installed application binaries and helper files
	appFiles := []string{
		"neeo-vpn.exe",
		"wintun.dll",
		"libcronet.dll",
		"neeo-vpn.ico",
		"Launch Neeo VPN.vbs",
		"README.txt",
		"winws2.exe",
		"WinDivert.dll.neeo-pending",
		"WinDivert64.sys.neeo-pending",
		"WinDivert.dll",
		"WinDivert64.sys",
		"cygwin1.dll",
		"zapret-lib.lua",
		"zapret-antidpi.lua",
		"zapret-license.txt",
		"neeo-flow.lua",
	}
	for i := 0; i < 58; i++ {
		appFiles = append(appFiles, fmt.Sprintf("neeo-probe-%d.exe", i))
	}
	for _, f := range appFiles {
		p := filepath.Join(installDir, f)
		if err := removeWithRetry(p); err != nil {
			if (f == "WinDivert64.sys" || f == "WinDivert.dll") && winutil.WinDivertLocked(err) {
				// The kernel may still be unloading the driver. Do not remove a shared service.
				if err = winutil.ScheduleDeleteOnReboot(p); err == nil {
					continue
				}
			}
			return fmt.Errorf("не удалось удалить %s: %w", f, err)
		}
	}
	if entries, err := os.ReadDir(installDir); err == nil {
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), ".neeo-install-") {
				_ = os.RemoveAll(filepath.Join(installDir, e.Name()))
			}
		}
	}

	// 5. Optionally remove user data directory (user_config.json, caches, webview2)
	if removeData {
		_ = os.RemoveAll(filepath.Join(installDir, "data"))
		if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
			_ = os.RemoveAll(filepath.Join(localAppData, "NeeoVPN", "webview2"))
		}
	}

	// 6. Schedule native removal of uninstall.exe (and installDir if empty) on reboot via Win32 MoveFileExW (zero cmd.exe)
	winutil.ScheduleDeleteOnReboot(selfExe)
	if removeData {
		winutil.ScheduleDeleteOnReboot(installDir)
	}

	// 7. Refresh Windows Explorer shell icon/shortcut cache
	const shcneAssocChanged = 0x08000000
	const shcnfIDList = 0x0000
	_, _, _ = procSHChangeNotify.Call(shcneAssocChanged, shcnfIDList, 0, 0)
	return nil
}

func parseArgs() (silent bool, removeData bool) {
	for _, a := range os.Args[1:] {
		switch strings.ToLower(strings.TrimSpace(a)) {
		case "--silent", "/s", "-s":
			silent = true
		case "--remove-data":
			removeData = true
		}
	}
	return silent, removeData
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func showMessageBox(hwnd syscall.Handle, title, text string, flags uint32) int {
	ret, _, _ := procMessageBoxW.Call(
		uintptr(hwnd),
		uintptr(unsafe.Pointer(mustUTF16Ptr(text))),
		uintptr(unsafe.Pointer(mustUTF16Ptr(title))),
		uintptr(flags),
	)
	return int(ret)
}

func mustUTF16Ptr(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

const uninstallerHTML = `<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8" />
<title>Удаление Neeo VPN</title>
<style>
  :root {
    --bg: #fafafa;
    --surface: #ffffff;
    --surface-subtle: #f4f4f5;
    --border: rgba(17, 17, 19, 0.08);
    --border-strong: rgba(17, 17, 19, 0.14);
    --text: #111113;
    --text-2: #52525b;
    --accent: #2563eb;
    --danger: #dc2626;
    --danger-hover: #b91c1c;
    --ok: #15803d;
  }
  * { box-sizing: border-box; user-select: none; }
  html, body {
    margin: 0; padding: 0; height: 100%; overflow: hidden;
    background: var(--bg); color: var(--text);
    font-family: "Inter", "Segoe UI Variable", "Segoe UI", system-ui, -apple-system, sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  .wrap {
    height: 100vh; padding: 24px;
    display: flex; flex-direction: column; justify-content: space-between; gap: 16px;
  }
  .head { display: flex; align-items: center; gap: 14px; }
  .head img {
    width: 44px; height: 44px; border-radius: 10px;
    border: 1px solid var(--border); background: #fff; flex-shrink: 0;
  }
  h1 { margin: 0; font-size: 18px; font-weight: 600; letter-spacing: -0.02em; line-height: 1.25; }
  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; padding: 16px 20px;
  }
  .path {
    font-family: "Cascadia Code", Consolas, monospace;
    font-size: 12px; color: var(--text-2);
    background: var(--surface-subtle); border: 1px solid var(--border);
    border-radius: 8px; padding: 8px 12px; word-break: break-all;
  }
  .toggle {
    display: flex; align-items: center; gap: 8px; margin-top: 14px;
    font-size: 13px; color: var(--text); cursor: pointer; line-height: 1.4;
  }
  .toggle input { width: 16px; height: 16px; margin: 0; accent-color: var(--danger); cursor: pointer; flex-shrink: 0; }
  .status { font-size: 12px; color: var(--text-2); margin-top: 12px; min-height: 16px; font-weight: 500; display: none; }
  .status.ok { color: var(--ok); display: block; }
  .status.err { color: var(--danger); display: block; }
  .status.busy { color: var(--text-2); display: block; }
  .foot { display: flex; justify-content: flex-end; gap: 8px; }
  .btn {
    height: 36px; border: 1px solid transparent; border-radius: 8px; padding: 0 16px;
    font-size: 13px; font-weight: 500; font-family: inherit; cursor: pointer;
    transition: background-color 140ms ease, opacity 140ms ease;
  }
  .btn:disabled { opacity: 0.45; cursor: default; }
  .btn.danger { background: var(--danger); color: #fff; }
  .btn.danger:hover { background: var(--danger-hover); }
  .btn.accent { background: var(--accent); color: #fff; }
  .btn.sec { background: var(--surface); border-color: var(--border-strong); color: var(--text); }
  .btn.sec:hover { background: var(--surface-subtle); }
</style>
</head>
<body>
<div class="wrap">
  <div class="head">
    <img src="/assets/logo-mark.png" alt="Neeo VPN" />
    <h1 id="titleHeading">Удаление Neeo VPN</h1>
  </div>

  <div class="card">
    <div class="path" id="dirPath">...</div>
    <label class="toggle">
      <input id="chkData" type="checkbox" />
      <span id="lblData">Удалить настройки, подписки, наборы правил и кэш (data)</span>
    </label>
    <div class="status" id="st"></div>
  </div>

  <div class="foot" id="footPre">
    <button class="btn sec" id="cancelBtn" onclick="doClose()">Отмена</button>
    <button class="btn danger" id="delBtn" onclick="doUninstall()">Удалить</button>
  </div>
  <div class="foot" id="footDone" style="display:none;">
    <button class="btn accent" id="closeBtn" onclick="doClose()">Закрыть</button>
  </div>
</div>
<script>
const LANG = (window.__NEEO_LANG__ === 'en' || (!window.__NEEO_LANG__ && !(navigator.language || '').toLowerCase().startsWith('ru'))) ? 'en' : 'ru';
const STR = LANG === 'en' ? {
  title: 'Uninstall Neeo VPN',
  removeData: 'Delete settings, subscriptions, rule sets, and cache (data)',
  cancel: 'Cancel',
  del: 'Uninstall',
  close: 'Close',
  busy: 'Uninstalling...',
  done: 'Uninstalled',
  err: 'Uninstall failed',
  errPrefix: 'Error: '
} : {
  title: 'Удаление Neeo VPN',
  removeData: 'Удалить настройки, подписки, наборы правил и кэш (data)',
  cancel: 'Отмена',
  del: 'Удалить',
  close: 'Закрыть',
  busy: 'Удаление...',
  done: 'Удалено',
  err: 'Ошибка удаления',
  errPrefix: 'Ошибка: '
};
document.documentElement.lang = LANG;
document.title = STR.title;
document.getElementById('titleHeading').textContent = STR.title;
document.getElementById('lblData').textContent = STR.removeData;
document.getElementById('cancelBtn').textContent = STR.cancel;
document.getElementById('delBtn').textContent = STR.del;
document.getElementById('closeBtn').textContent = STR.close;

function apiHeaders(extra) {
  return Object.assign({ 'X-Neeo-Token': window.__NEEO_TOKEN__ || '' }, extra || {});
}
fetch('/api/info', { headers: apiHeaders() }).then(r=>r.json()).then(d => {
  document.getElementById('dirPath').textContent = d.dir || '';
});
async function doUninstall() {
  const btn = document.getElementById('delBtn');
  const st = document.getElementById('st');
  const removeData = document.getElementById('chkData').checked;
  btn.disabled = true;
  st.className = 'status busy';
  st.textContent = STR.busy;
  try {
    const res = await fetch('/api/uninstall', {
      method: 'POST',
      headers: apiHeaders({'Content-Type': 'application/json'}),
      body: JSON.stringify({ remove_data: removeData })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || STR.err);
    st.className = 'status ok';
    st.textContent = STR.done;
    document.getElementById('footPre').style.display = 'none';
    document.getElementById('footDone').style.display = 'flex';
  } catch (e) {
    st.className = 'status err';
    st.textContent = STR.errPrefix + e.message;
    btn.disabled = false;
  }
}
async function doClose() {
  await fetch('/api/close', { method: 'POST', headers: apiHeaders() });
}
</script>
</body>
</html>`
