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

const (
	appVersion    = "0.9.0"
	appPublisher  = "Neeo VPN"
	appProjectURL = "https://github.com/Neeo1993/neeo-vpn"
)

//go:embed assets/neeo-vpn.exe.gz
var embeddedAppGz []byte

//go:embed assets/wintun.dll.gz
var embeddedWintunGz []byte

//go:embed assets/libcronet.dll.gz
var embeddedCronetGz []byte

//go:embed assets/uninstall.exe.gz
var embeddedUninstallGz []byte

//go:embed assets/antidpi.gz
var embeddedAntiDPI []byte

//go:embed assets/logo_mark.png
var embeddedLogoMarkPNG []byte

//go:embed assets/icon.ico
var embeddedIconICO []byte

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
	procSHBrowseForFolderW       = shell32.NewProc("SHBrowseForFolderW")
	procSHGetPathFromIDListW     = shell32.NewProc("SHGetPathFromIDListW")
	procSHChangeNotify           = shell32.NewProc("SHChangeNotify")
	procCoInitializeEx           = ole32.NewProc("CoInitializeEx")
	procCoTaskMemFree            = ole32.NewProc("CoTaskMemFree")
	procCoUninitialize           = ole32.NewProc("CoUninitialize")
)

const (
	mbOK              = 0x00000000
	mbIconError       = 0x00000010
	mbIconInformation = 0x00000040

	wmSetIcon     = 0x0080
	iconSmall     = 0
	iconBig       = 1
	imageIcon     = 1
	lrDefaultSize = 0x00000040
	lrShared      = 0x00008000

	bifReturnOnlyFSDirs = 0x00000001
	bifEditBox          = 0x00000010
	bifNewDialogStyle   = 0x00000040
)

type browseInfoW struct {
	hwndOwner      syscall.Handle
	pidlRoot       uintptr
	pszDisplayName *uint16
	lpszTitle      *uint16
	ulFlags        uint32
	lpfn           uintptr
	lParam         uintptr
	iImage         int32
}

func main() {
	runtime.LockOSThread()
	if hr, _, _ := procCoInitializeEx.Call(0, 0x2); hr == 0 || hr == 1 {
		defer procCoUninitialize.Call()
	}

	targetDir, updateDir, createShortcut, installPresets, silent := parseCLIArgs()

	// Silent in-place self-update mode triggered by NeeoVPNService (runs under SYSTEM, zero UAC)
	if updateDir != "" {
		time.Sleep(600 * time.Millisecond)
		validDir, err := validateInstallDir(updateDir)
		if err != nil {
			if f, ferr := os.CreateTemp("", "neeo-update-error-*.log"); ferr == nil {
				_, _ = fmt.Fprintf(f, "%s invalid update dir: %v\n", time.Now().Format(time.RFC3339), err)
				_ = f.Close()
			}
			os.Exit(1)
		}
		if err := performInstall(validDir, false, false, true); err != nil {
			errLogDir := filepath.Join(validDir, "data")
			_ = os.MkdirAll(errLogDir, 0o755)
			_ = os.WriteFile(
				filepath.Join(errLogDir, "update_error.log"),
				[]byte(fmt.Sprintf("%s update failed: %v\n", time.Now().Format(time.RFC3339), err)),
				0o644,
			)
			os.Exit(1)
		}
		// Give NeeoVPNService a moment to bind its Named Pipe before relaunching the user UI.
		time.Sleep(450 * time.Millisecond)
		exePath := filepath.Join(validDir, "neeo-vpn.exe")
		var launchErr error
		for attempt := 0; attempt < 2; attempt++ {
			launchErr = winutil.LaunchInActiveUserSession(exePath, validDir)
			if launchErr == nil {
				break
			}
			time.Sleep(600 * time.Millisecond)
		}
		if launchErr != nil {
			_ = os.WriteFile(
				filepath.Join(validDir, "data", "update_relaunch.log"),
				[]byte(fmt.Sprintf("%s relaunch failed: %v\n", time.Now().Format(time.RFC3339), launchErr)),
				0o644,
			)
		}
		return
	}

	if silent {
		validDir, err := validateInstallDir(targetDir)
		if err != nil {
			showMessageBox(0, "Neeo VPN", "Недопустимая папка установки:\n"+err.Error(), mbOK|mbIconError)
			os.Exit(1)
		}
		if err := performInstall(validDir, createShortcut, installPresets, false); err != nil {
			showMessageBox(0, "Neeo VPN", "Ошибка установки:\n"+err.Error(), mbOK|mbIconError)
			os.Exit(1)
		}
		if err := applyPostInstallPrefs(validDir, nil); err != nil {
			showMessageBox(0, "Neeo VPN", "Ошибка настройки службы:\n"+err.Error(), mbOK|mbIconError)
			os.Exit(1)
		}
		showMessageBox(0, "Neeo VPN", "Neeo VPN "+appVersion+" установлен:\n"+validDir+restartNotice(validDir), mbOK|mbIconInformation)
		return
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		showMessageBox(0, "Neeo VPN", "Ошибка запуска установщика: "+err.Error(), mbOK|mbIconError)
		return
	}
	defer ln.Close()

	tokenBuf := make([]byte, 32)
	if _, err := rand.Read(tokenBuf); err != nil {
		showMessageBox(0, "Neeo VPN", "Ошибка генерации токена сеанса: "+err.Error(), mbOK|mbIconError)
		return
	}
	sessionToken := hex.EncodeToString(tokenBuf)
	expectedHost := ln.Addr().String()
	expectedOrigin := "http://" + expectedHost

	var ownerHWND syscall.Handle
	var wv webview2.WebView
	var stateMu sync.Mutex
	var installedDir string
	var installDone bool
	var postInstallDone bool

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
		_, _ = w.Write([]byte(installerHTML))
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
	mux.HandleFunc("/api/defaults", guard(http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"default_dir": defaultInstallDir(),
			"version":     appVersion,
		})
	}))
	mux.HandleFunc("/api/browse", guard(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		chosen := browseFolder(ownerHWND)
		if chosen != "" {
			if !strings.EqualFold(filepath.Base(chosen), "NeeoVPN") && !strings.EqualFold(filepath.Base(chosen), "Neeo VPN") {
				chosen = filepath.Join(chosen, "NeeoVPN")
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"path": chosen})
	}))
	mux.HandleFunc("/api/install", guard(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		stateMu.Lock()
		defer stateMu.Unlock()

		if installDone {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "установка уже выполнена"})
			return
		}

		var req struct {
			Dir      string `json:"dir"`
			Shortcut bool   `json:"shortcut"`
			Presets  bool   `json:"presets"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		validDir, err := validateInstallDir(req.Dir)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		existing, _, err := readConfig(filepath.Join(validDir, "data", "user_config.json"))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if err := performInstall(validDir, req.Shortcut, req.Presets, false); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}

		installedDir = validDir
		installDone = true

		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "dir": validDir, "reboot_required": rebootPending(validDir), "preferences": savedPreferences(existing)})
	}))
	mux.HandleFunc("/api/post-install", guard(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		stateMu.Lock()
		defer stateMu.Unlock()

		if !installDone || installedDir == "" {
			writeJSON(w, http.StatusPreconditionFailed, map[string]any{"error": "установка ещё не завершена"})
			return
		}
		if postInstallDone {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "финальная настройка уже выполнена"})
			return
		}
		trustedDir := installedDir

		var req installPreferences
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if err := applyPostInstallPrefs(trustedDir, &req); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}

		postInstallDone = true

		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		if wv != nil {
			wv.Dispatch(func() { wv.Terminate() })
		}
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
	winTitle := "Установка Neeo VPN " + appVersion
	if enUI {
		winTitle = "Install Neeo VPN " + appVersion
	}
	dataDir := filepath.Join(os.TempDir(), "neeo-vpn-setup-wv2")
	wv = webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  dataDir,
		WindowOptions: webview2.WindowOptions{
			Title:  winTitle,
			Width:  560,
			Height: 370,
			Center: true,
		},
	})
	if wv == nil {
		target, vErr := validateInstallDir(defaultInstallDir())
		if vErr != nil {
			target, vErr = validateInstallDir(`C:\Program Files\NeeoVPN`)
		}
		if vErr != nil {
			showMessageBox(0, "Neeo VPN", vErr.Error(), mbOK|mbIconError)
			return
		}
		if err := performInstall(target, true, true, false); err != nil {
			prefix := "Ошибка установки:\n"
			if enUI {
				prefix = "Installation error:\n"
			}
			showMessageBox(0, "Neeo VPN", prefix+err.Error(), mbOK|mbIconError)
			return
		}
		if err := applyPostInstallPrefs(target, nil); err != nil {
			prefix := "Ошибка настройки службы:\n"
			if enUI {
				prefix = "Service setup error:\n"
			}
			showMessageBox(0, "Neeo VPN", prefix+err.Error(), mbOK|mbIconError)
			return
		}
		doneMsg := "Neeo VPN " + appVersion + " установлен:\n" + target
		if enUI {
			doneMsg = "Neeo VPN " + appVersion + " installed:\n" + target
		}
		showMessageBox(0, "Neeo VPN", doneMsg+restartNotice(target), mbOK|mbIconInformation)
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
	wv.SetSize(560, 370, webview2.HintFixed)
	wv.Navigate("http://" + ln.Addr().String())
	wv.Run()
}

func isEnglishWindowsUI() bool {
	langID, _, _ := procGetUserDefaultUILanguage.Call()
	return langID != 0 && (langID&0x3ff) != 0x19
}

func validateInstallDir(raw string) (string, error) {
	dir := strings.TrimSpace(raw)
	if dir == "" {
		return "", fmt.Errorf("укажите папку установки")
	}
	if strings.HasPrefix(dir, `\\`) || strings.HasPrefix(dir, "//") {
		return "", fmt.Errorf("сетевые пути (UNC) не поддерживаются")
	}
	if strings.Contains(dir, "..") {
		return "", fmt.Errorf("недопустимый путь установки")
	}
	clean := filepath.Clean(dir)
	if !filepath.IsAbs(clean) || len(clean) < 3 || clean[1] != ':' || (clean[2] != '\\' && clean[2] != '/') || filepath.Dir(clean) == clean {
		return "", fmt.Errorf("укажите локальную папку установки (например, C:\\Program Files\\NeeoVPN)")
	}
	// Reject existing symlinks / junction points along the path hierarchy and data paths.
	checkNoReparse := func(p string) error {
		p16, err := windows.UTF16PtrFromString(p)
		if err != nil {
			return fmt.Errorf("недопустимый путь установки")
		}
		if attrs, aErr := windows.GetFileAttributes(p16); aErr == nil {
			if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				return fmt.Errorf("путь установки содержит символическую ссылку или точку повторного анализа: %s", p)
			}
		}
		return nil
	}
	cur := clean
	for {
		if err := checkNoReparse(cur); err != nil {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	for _, sub := range []string{filepath.Join(clean, "data"), filepath.Join(clean, "data", "user_config.json")} {
		if err := checkNoReparse(sub); err != nil {
			return "", err
		}
	}
	return clean, nil
}

func acquireInstallLock() (windows.Handle, error) {
	// Interactive setup and a service update can run in different sessions.
	lock, err := windows.CreateMutex(nil, false, mustUTF16Ptr(`Global\NeeoVPNInstall`))
	if err != nil {
		if lock != 0 {
			_ = windows.CloseHandle(lock)
		}
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return 0, errors.New("уже выполняется другая установка или обновление Neeo VPN")
		}
		return 0, fmt.Errorf("блокировка установки Neeo: %w", err)
	}
	return lock, nil
}

func performInstall(targetDir string, createShortcut bool, installPresets bool, isUpdate bool) error {
	lock, err := acquireInstallLock()
	if err != nil {
		return err
	}
	defer windows.CloseHandle(lock)
	cfgPath := filepath.Join(targetDir, "data", "user_config.json")
	if !isUpdate {
		doc, _, err := readConfig(cfgPath)
		if err != nil {
			return err
		}
		if installPresets {
			if err := applyRFPresets(doc); err != nil {
				return err
			}
		}
	}
	pack, err := readAntiDPI(embeddedAntiDPI)
	if err != nil {
		return fmt.Errorf("AntiDPI: %w", err)
	}
	dataDir := filepath.Join(targetDir, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return err
	}
	exePath := filepath.Join(targetDir, "neeo-vpn.exe")
	iconPath := filepath.Join(targetDir, "neeo-vpn.ico")
	uninstallPath := filepath.Join(targetDir, "uninstall.exe")
	readmeTxt := "Neeo VPN " + appVersion + " (Windows x64)\r\n" +
		"==================================\r\n\r\n" +
		"Компоненты:\r\n" +
		"  - neeo-vpn.exe    (служба NeeoVPNService + клиентский UI)\r\n" +
		"  - wintun.dll\r\n" +
		"  - libcronet.dll\r\n" +
		"  - uninstall.exe\r\n"

	assets := setupAssets{
		gzip: []antiDPIFile{
			{"neeo-vpn.exe", embeddedAppGz},
			{"wintun.dll", embeddedWintunGz},
			{"libcronet.dll", embeddedCronetGz},
			{"uninstall.exe", embeddedUninstallGz},
		},
		plain: []antiDPIFile{{"neeo-vpn.ico", embeddedIconICO}, {"README.txt", []byte(readmeTxt)}},
		pack:  pack,
	}
	start := func() error {
		err := winutil.InstallAndStartService(exePath, dataDir)
		if errors.Is(err, winutil.ErrServiceRollback) {
			return rollbackError{err}
		}
		return err
	}
	totalBytes, err := assets.install(targetDir, setupActions{
		driver:  driverUpdate{active: winDivertActive, locked: winutil.WinDivertLocked, replace: antiDPIFile.install, schedule: scheduleReplacement},
		stop:    winutil.StopService,
		restart: winutil.RestartExistingService,
		closeClient: func() {
			winutil.TerminateProcessesByPath(exePath)
			time.Sleep(350 * time.Millisecond)
		},
		start: func() error {
			if installPresets && !isUpdate {
				if err := updateConfig(cfgPath, applyRFPresets, start); err != nil {
					return fmt.Errorf("установка пресетов: %w", err)
				}
				return nil
			}
			return start()
		},
	})
	if err != nil {
		var committed configCleanupError
		if !errors.As(err, &committed) {
			return err
		}
	}
	clearPendingDeletes(targetDir)
	_ = os.Remove(filepath.Join(targetDir, "Launch Neeo VPN.vbs"))

	// 3. Create native COM shortcuts pointing directly to neeo-vpn.exe (unprivileged, zero UAC!)
	if smDir := winutil.StartMenuProgramsDir(); smDir != "" {
		appFolder := filepath.Join(smDir, "Neeo VPN")
		_ = winutil.CreateShortcut(filepath.Join(appFolder, "Neeo VPN.lnk"), exePath, "", targetDir, iconPath, "Neeo VPN")
		_ = winutil.CreateShortcut(filepath.Join(appFolder, "Удалить Neeo VPN.lnk"), uninstallPath, "", targetDir, iconPath, "Удалить Neeo VPN")
	}
	if createShortcut && !isUpdate {
		if desk := winutil.DesktopDir(); desk != "" {
			_ = winutil.CreateShortcut(filepath.Join(desk, "Neeo VPN.lnk"), exePath, "", targetDir, iconPath, "Neeo VPN")
		}
	}

	// 4. Register in Windows Apps & Features via native Win32 Registry API
	_ = winutil.RegisterUninstall(appVersion, appPublisher, appProjectURL, targetDir, totalBytes)

	const shcneAssocChanged = 0x08000000
	const shcnfIDList = 0x0000
	_, _, _ = procSHChangeNotify.Call(shcneAssocChanged, shcnfIDList, 0, 0)
	return nil
}

func applyPostInstallPrefs(targetDir string, preferences *installPreferences) error {
	lock, err := acquireInstallLock()
	if err != nil {
		return err
	}
	defer windows.CloseHandle(lock)
	dataDir := filepath.Join(targetDir, "data")
	path := filepath.Join(dataDir, "user_config.json")
	exe := filepath.Join(targetDir, "neeo-vpn.exe")
	if _, _, err := readConfig(path); err != nil {
		return err
	}
	if _, err := winutil.StopService(); err != nil {
		return err
	}
	start := func() error { return winutil.InstallAndStartService(exe, dataDir) }
	err = updateConfig(path, func(doc map[string]any) error {
		if preferences == nil {
			existing := savedPreferences(doc)
			preferences = &existing
		}
		setDefaults(doc)
		doc["auto_start"] = preferences.AutoStart
		doc["minimize_to_tray"] = preferences.MinimizeToTray
		return nil
	}, start)
	if err != nil {
		var committed configCleanupError
		if errors.As(err, &committed) {
			return winutil.SetAutoStart(exe, preferences.AutoStart)
		}
		var failed rollbackError
		if !errors.As(err, &failed) {
			if restartErr := start(); restartErr != nil {
				return fmt.Errorf("%w. Перезапуск службы: %v", err, restartErr)
			}
		}
		return err
	}
	return winutil.SetAutoStart(exe, preferences.AutoStart)
}

func browseFolder(owner syscall.Handle) string {
	var display [260]uint16
	bi := browseInfoW{
		hwndOwner:      owner,
		pszDisplayName: &display[0],
		lpszTitle:      mustUTF16Ptr("Папка установки"),
		ulFlags:        bifReturnOnlyFSDirs | bifNewDialogStyle | bifEditBox,
	}
	pidl, _, _ := procSHBrowseForFolderW.Call(uintptr(unsafe.Pointer(&bi)))
	if pidl == 0 {
		return ""
	}
	defer procCoTaskMemFree.Call(pidl)

	var pathBuf [260]uint16
	ok, _, _ := procSHGetPathFromIDListW.Call(pidl, uintptr(unsafe.Pointer(&pathBuf[0])))
	if ok == 0 {
		return ""
	}
	return syscall.UTF16ToString(pathBuf[:])
}

func defaultInstallDir() string {
	if existing := winutil.ReadExistingInstallDir(); existing != "" {
		return existing
	}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		return filepath.Join(pf, "NeeoVPN")
	}
	return `C:\Program Files\NeeoVPN`
}

func parseCLIArgs() (targetDir string, updateDir string, createShortcut bool, installPresets bool, silent bool) {
	createShortcut = true
	installPresets = true
	for i := 1; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "--install-dir":
			if i+1 < len(os.Args) {
				targetDir = os.Args[i+1]
				silent = true
				i++
			}
		case "--update-dir":
			if i+1 < len(os.Args) {
				updateDir = os.Args[i+1]
				i++
			}
		case "--no-shortcut":
			createShortcut = false
		case "--no-presets":
			installPresets = false
		}
	}
	return targetDir, updateDir, createShortcut, installPresets, silent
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

const installerHTML = `<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8" />
<title>Установка Neeo VPN</title>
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
    --accent-hover: #1d4ed8;
    --ok: #15803d;
    --err: #dc2626;
  }
  * { box-sizing: border-box; user-select: none; }
  input { user-select: text; }
  html, body {
    margin: 0;
    padding: 0;
    height: 100%;
    overflow: hidden;
    background: var(--bg);
    color: var(--text);
    font-family: "Inter", "Segoe UI Variable", "Segoe UI", system-ui, -apple-system, sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  .wrap {
    height: 100vh;
    padding: 24px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 16px;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 14px;
  }
  .head img {
    width: 44px;
    height: 44px;
    border-radius: 10px;
    border: 1px solid var(--border);
    background: #ffffff;
    flex-shrink: 0;
  }
  .title-row {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  h1 {
    margin: 0;
    font-size: 19px;
    font-weight: 600;
    letter-spacing: -0.02em;
    color: var(--text);
    line-height: 1.25;
  }
  .ver {
    font-size: 11px;
    font-weight: 500;
    color: var(--text-2);
    background: var(--surface-subtle);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 2px 7px;
  }

  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px;
  }
  label.fld-lbl {
    display: block;
    font-size: 12px;
    color: var(--text-2);
    margin-bottom: 8px;
    font-weight: 500;
  }
  .path-row {
    display: flex;
    gap: 8px;
  }
  input[type=text] {
    flex: 1;
    height: 36px;
    background: var(--surface-subtle);
    color: var(--text);
    border: 1px solid var(--border-strong);
    border-radius: 8px;
    padding: 0 12px;
    font-size: 13px;
    font-family: inherit;
    outline: none;
    transition: border-color 140ms cubic-bezier(0.22, 1, 0.36, 1), background-color 140ms cubic-bezier(0.22, 1, 0.36, 1);
  }
  input[type=text]:focus {
    border-color: var(--accent);
    background: var(--surface);
    box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.14);
  }

  .opts {
    display: flex;
    flex-direction: column;
    gap: 12px;
    margin-top: 16px;
  }
  .toggle {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 0;
    font-size: 13px;
    color: var(--text);
    font-weight: 400;
    cursor: pointer;
    line-height: 1.35;
  }
  .toggle input {
    width: 16px;
    height: 16px;
    margin: 0;
    accent-color: var(--accent);
    cursor: pointer;
    flex-shrink: 0;
  }

  .progress-wrap {
    display: none;
    margin-top: 16px;
  }
  .bar-bg {
    height: 4px;
    background: var(--surface-subtle);
    border-radius: 999px;
    overflow: hidden;
  }
  .bar-fill {
    height: 100%;
    width: 0%;
    background: var(--accent);
    border-radius: 999px;
    transition: width 240ms cubic-bezier(0.22, 1, 0.36, 1);
  }
  .status {
    font-size: 12px;
    color: var(--text-2);
    margin-top: 8px;
    min-height: 16px;
    font-weight: 500;
  }
  .status.ok { color: var(--ok); }
  .status.err { color: var(--err); }

  #stepDone { min-height: 0; overflow-y: auto; }
  #postError { overflow-wrap: anywhere; user-select: text; }
  .done-title {
    font-size: 14px;
    font-weight: 600;
    color: var(--ok);
    margin: 0 0 4px;
  }
  .done-path {
    font-family: "Cascadia Code", Consolas, monospace;
    font-size: 12px;
    color: var(--text-2);
    word-break: break-all;
  }

  .foot {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  .btn {
    height: 36px;
    border: 1px solid transparent;
    border-radius: 8px;
    padding: 0 16px;
    font-size: 13px;
    font-weight: 500;
    font-family: inherit;
    cursor: pointer;
    background: var(--accent);
    color: #ffffff;
    transition: background-color 140ms cubic-bezier(0.22, 1, 0.36, 1), border-color 140ms cubic-bezier(0.22, 1, 0.36, 1), opacity 140ms cubic-bezier(0.22, 1, 0.36, 1);
  }
  .btn:hover { background: var(--accent-hover); }
  .btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .btn:disabled { opacity: 0.45; cursor: default; }
  .btn.sec {
    background: var(--surface);
    border-color: var(--border-strong);
    color: var(--text);
  }
  .btn.sec:hover { background: var(--surface-subtle); }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { transition: none !important; }
  }
</style>
</head>
<body>
<div class="wrap">
  <div class="head">
    <img src="/assets/logo-mark.png" alt="Neeo VPN" />
    <div class="title-row">
      <h1 id="titleHeading">Установка Neeo VPN</h1>
      <span class="ver" id="verTag">v0.9.0</span>
    </div>
  </div>

  <!-- Step 1: Install Options -->
  <div class="card" id="stepInstall">
    <label class="fld-lbl" id="dirLabel" for="dirInput">Папка установки</label>
    <div class="path-row">
      <input id="dirInput" type="text" placeholder="C:\Program Files\NeeoVPN" />
      <button class="btn sec" id="browseBtn" onclick="doBrowse()">Обзор...</button>
    </div>

    <div class="opts">
      <label class="toggle">
        <input id="chkShortcut" type="checkbox" checked />
        <span id="lblShortcut">Создать ярлык на рабочем столе</span>
      </label>
      <label class="toggle">
        <input id="chkPresets" type="checkbox" checked />
        <span id="lblPresets">Установить пресеты для РФ</span>
      </label>
    </div>

    <div class="progress-wrap" id="progWrap">
      <div class="bar-bg"><div class="bar-fill" id="barFill"></div></div>
      <div class="status" id="statusText">Установка...</div>
    </div>
  </div>

  <!-- Step 2: Post-Install Preferences before Closing -->
  <div class="card" id="stepDone" style="display:none;">
    <div class="done-title" id="doneTitle">Установлено</div>
    <div class="done-path" id="donePath"></div>
    <div class="status" id="restartNotice" role="status" hidden></div>
    <div class="opts">
      <label class="toggle">
        <input id="chkPostAutoStart" type="checkbox" checked />
        <span id="lblPostAutoStart">Запускать вместе с загрузкой Windows</span>
      </label>
      <label class="toggle">
        <input id="chkPostTray" type="checkbox" checked />
        <span id="lblPostTray">Не закрывать приложение при закрытии окна</span>
      </label>
    </div>
    <div id="postError" class="status err" role="alert" hidden></div>
  </div>

  <div class="foot" id="footPre">
    <button class="btn sec" id="cancelBtn" onclick="doClose()">Отмена</button>
    <button class="btn" id="installBtn" onclick="doInstall()">Установить</button>
  </div>
  <div class="foot" id="footDone" style="display:none;">
    <button class="btn sec" id="closeWithoutRetry" onclick="doClose()" hidden>Закрыть</button>
    <button class="btn" id="finishBtn" onclick="doFinishAndClose()">Закрыть</button>
  </div>
</div>

<script>
const LANG = (window.__NEEO_LANG__ === 'en' || (!window.__NEEO_LANG__ && !(navigator.language || '').toLowerCase().startsWith('ru'))) ? 'en' : 'ru';
const STR = LANG === 'en' ? {
  title: 'Install Neeo VPN',
  dirLabel: 'Installation folder',
  browse: 'Browse...',
  shortcut: 'Create Desktop shortcut',
  presets: 'Install Russia routing presets',
  installing: 'Installing...',
  doneTitle: 'Installed',
  restart: 'Restart Windows to finish updating WinDivert and use AntiDPI. VPN is available now.',
  postAutoStart: 'Launch on Windows startup',
  postTray: 'Keep running in tray when window is closed',
  cancel: 'Cancel',
  install: 'Install',
  close: 'Close',
  installErr: 'Installation failed',
  postErr: 'Could not finish saving preferences.',
  retry: 'Try again',
  errPrefix: 'Error: '
} : {
  title: 'Установка Neeo VPN',
  dirLabel: 'Папка установки',
  browse: 'Обзор...',
  shortcut: 'Создать ярлык на рабочем столе',
  presets: 'Установить пресеты для РФ',
  installing: 'Установка...',
  doneTitle: 'Установлено',
  restart: 'Перезагрузите Windows, чтобы завершить обновление WinDivert и включить AntiDPI. VPN уже доступен.',
  postAutoStart: 'Запускать вместе с загрузкой Windows',
  postTray: 'Не закрывать приложение при закрытии окна',
  cancel: 'Отмена',
  install: 'Установить',
  close: 'Закрыть',
  installErr: 'Ошибка установки',
  postErr: 'Не удалось завершить сохранение настроек.',
  retry: 'Повторить',
  errPrefix: 'Ошибка: '
};
document.documentElement.lang = LANG;
document.title = STR.title;
document.getElementById('titleHeading').textContent = STR.title;
document.getElementById('dirLabel').textContent = STR.dirLabel;
document.getElementById('browseBtn').textContent = STR.browse;
document.getElementById('lblShortcut').textContent = STR.shortcut;
document.getElementById('lblPresets').textContent = STR.presets;
document.getElementById('statusText').textContent = STR.installing;
document.getElementById('doneTitle').textContent = STR.doneTitle;
document.getElementById('lblPostAutoStart').textContent = STR.postAutoStart;
document.getElementById('lblPostTray').textContent = STR.postTray;
document.getElementById('cancelBtn').textContent = STR.cancel;
document.getElementById('installBtn').textContent = STR.install;
document.getElementById('finishBtn').textContent = STR.close;
document.getElementById('closeWithoutRetry').textContent = STR.close;

let installedDir = '';
function apiHeaders(extra) {
  return Object.assign({ 'X-Neeo-Token': window.__NEEO_TOKEN__ || '' }, extra || {});
}

fetch('/api/defaults', { headers: apiHeaders() }).then(r=>r.json()).then(d => {
  document.getElementById('dirInput').value = d.default_dir || '';
  if (d.version) document.getElementById('verTag').textContent = 'v' + d.version;
});

async function doBrowse() {
  const r = await fetch('/api/browse', { method: 'POST', headers: apiHeaders() }).then(x=>x.json());
  if (r.path) document.getElementById('dirInput').value = r.path;
}

async function doInstall() {
  const dir = document.getElementById('dirInput').value.trim();
  const shortcut = document.getElementById('chkShortcut').checked;
  const presets = document.getElementById('chkPresets').checked;
  const btn = document.getElementById('installBtn');
  const wrap = document.getElementById('progWrap');
  const fill = document.getElementById('barFill');
  const st = document.getElementById('statusText');

  btn.disabled = true;
  document.getElementById('browseBtn').disabled = true;
  wrap.style.display = 'block';
  st.className = 'status';
  st.textContent = STR.installing;
  fill.style.width = '55%';

  try {
    const res = await fetch('/api/install', {
      method:'POST',
      headers: apiHeaders({'Content-Type':'application/json'}),
      body: JSON.stringify({ dir, shortcut, presets })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || STR.installErr);
    installedDir = data.dir;
    document.getElementById('chkPostAutoStart').checked = data.preferences.auto_start;
    document.getElementById('chkPostTray').checked = data.preferences.minimize_to_tray;
    fill.style.width = '100%';
    document.getElementById('donePath').textContent = installedDir;
    const notice = document.getElementById('restartNotice');
    notice.hidden = !data.reboot_required;
    notice.textContent = data.reboot_required ? STR.restart : '';
    document.getElementById('stepInstall').style.display = 'none';
    document.getElementById('stepDone').style.display = 'block';
    document.getElementById('footPre').style.display = 'none';
    document.getElementById('footDone').style.display = 'flex';
  } catch (e) {
    fill.style.width = '0%';
    st.className = 'status err';
    st.textContent = STR.errPrefix + e.message;
    btn.disabled = false;
    document.getElementById('browseBtn').disabled = false;
  }
}

async function doFinishAndClose() {
  const btn = document.getElementById('finishBtn');
  const close = document.getElementById('closeWithoutRetry');
  const error = document.getElementById('postError');
  if (btn.disabled) return;
  btn.disabled = true;
  close.hidden = error.hidden = true;
  try {
    const res = await fetch('/api/post-install', {
      method:'POST',
      headers: apiHeaders({'Content-Type':'application/json'}),
      body: JSON.stringify({
        auto_start: document.getElementById('chkPostAutoStart').checked,
        minimize_to_tray: document.getElementById('chkPostTray').checked
      })
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error(data.error || STR.postErr);
    }
  } catch (e) {
    error.textContent = STR.postErr + (e.message && e.message !== STR.postErr ? ' ' + e.message : '');
    close.hidden = error.hidden = false;
    btn.textContent = STR.retry;
    btn.disabled = false;
    error.scrollIntoView({block:'nearest'});
  }
}

async function doClose() {
  await fetch('/api/close', { method: 'POST', headers: apiHeaders() });
}
</script>
</body>
</html>`
