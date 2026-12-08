//go:build windows

package main

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2"
)

const (
	appVersion    = "0.5.2"
	appPublisher  = "Neeo VPN"
	appProjectURL = "https://github.com/Neeo1993/neeo-vpn"

	presetConfRuNetURL    = "https://codeberg.org/Neeo/RU-NET/raw/branch/main/RU-NET_Conf.conf"
	presetConfRuAllVPNURL = "https://codeberg.org/Neeo/RU-NET/raw/branch/main/RU-NET_Conf_allVPN.conf"
	presetCountryMMDBURL  = "https://raw.githubusercontent.com/runetfreedom/russia-blocked-geoip/release/Country.mmdb"
	presetASNMMDBURL      = "https://raw.githubusercontent.com/runetfreedom/russia-blocked-geoip/release/Country-asn.mmdb"
)

//go:embed assets/neeo-vpn.exe.gz
var embeddedAppGz []byte

//go:embed assets/wintun.dll.gz
var embeddedWintunGz []byte

//go:embed assets/libcronet.dll.gz
var embeddedCronetGz []byte

//go:embed assets/uninstall.exe.gz
var embeddedUninstallGz []byte

//go:embed assets/logo_mark.png
var embeddedLogoMarkPNG []byte

//go:embed assets/icon.ico
var embeddedIconICO []byte

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	user32                   = syscall.NewLazyDLL("user32.dll")
	shell32                  = syscall.NewLazyDLL("shell32.dll")
	ole32                    = syscall.NewLazyDLL("ole32.dll")
	procGetModuleHandleW     = kernel32.NewProc("GetModuleHandleW")
	procLoadImageW           = user32.NewProc("LoadImageW")
	procSendMessageW         = user32.NewProc("SendMessageW")
	procMessageBoxW          = user32.NewProc("MessageBoxW")
	procSHBrowseForFolderW   = shell32.NewProc("SHBrowseForFolderW")
	procSHGetPathFromIDListW = shell32.NewProc("SHGetPathFromIDListW")
	procShellExecuteW        = shell32.NewProc("ShellExecuteW")
	procSHChangeNotify       = shell32.NewProc("SHChangeNotify")
	procCoInitializeEx       = ole32.NewProc("CoInitializeEx")
	procCoTaskMemFree        = ole32.NewProc("CoTaskMemFree")
	procCoUninitialize       = ole32.NewProc("CoUninitialize")
)

const (
	mbOK              = 0x00000000
	mbIconError       = 0x00000010
	mbIconInformation = 0x00000040
	swShowNormal      = 1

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
	_, _, _ = procCoInitializeEx.Call(0, 0x2)
	defer procCoUninitialize.Call()

	targetDir, updateDir, createShortcut, installPresets, silent := parseCLIArgs()

	// Silent in-place self-update mode triggered by the running app's "Обновить" button
	if updateDir != "" {
		time.Sleep(700 * time.Millisecond)
		if err := performInstall(updateDir, false, false, true); err != nil {
			showMessageBox(0, "Neeo VPN", "Ошибка обновления:\n"+err.Error(), mbOK|mbIconError)
			os.Exit(1)
		}
		exePath := filepath.Join(updateDir, "neeo-vpn.exe")
		cmd := exec.Command(exePath)
		cmd.Dir = updateDir
		_ = cmd.Start()
		return
	}

	if silent {
		if err := performInstall(targetDir, createShortcut, installPresets, false); err != nil {
			showMessageBox(0, "Neeo VPN", "Ошибка установки:\n"+err.Error(), mbOK|mbIconError)
			os.Exit(1)
		}
		_ = applyPostInstallPrefs(targetDir, true, true)
		showMessageBox(0, "Neeo VPN", "Neeo VPN "+appVersion+" установлен:\n"+targetDir, mbOK|mbIconInformation)
		return
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		showMessageBox(0, "Neeo VPN", "Ошибка запуска установщика: "+err.Error(), mbOK|mbIconError)
		return
	}
	defer ln.Close()

	var ownerHWND syscall.Handle
	var wv webview2.WebView

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(installerHTML))
	})
	mux.HandleFunc("/assets/logo-mark.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(embeddedLogoMarkPNG)
	})
	mux.HandleFunc("/api/defaults", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"default_dir": defaultInstallDir(),
			"version":     appVersion,
		})
	})
	mux.HandleFunc("/api/browse", func(w http.ResponseWriter, r *http.Request) {
		chosen := browseFolder(ownerHWND)
		if chosen != "" {
			if !strings.EqualFold(filepath.Base(chosen), "NeeoVPN") && !strings.EqualFold(filepath.Base(chosen), "Neeo VPN") {
				chosen = filepath.Join(chosen, "NeeoVPN")
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"path": chosen})
	})
	mux.HandleFunc("/api/install", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Dir      string `json:"dir"`
			Shortcut bool   `json:"shortcut"`
			Presets  bool   `json:"presets"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		dir := strings.TrimSpace(req.Dir)
		if dir == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Укажите папку установки"})
			return
		}
		if err := performInstall(dir, req.Shortcut, req.Presets, false); err != nil {
			if os.IsPermission(err) {
				if relaunchElevated(ownerHWND, dir, req.Shortcut, req.Presets) {
					writeJSON(w, http.StatusOK, map[string]any{"elevated": true})
					if wv != nil {
						wv.Dispatch(func() { wv.Terminate() })
					}
					return
				}
			}
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "dir": dir})
	})
	mux.HandleFunc("/api/post-install", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Dir            string `json:"dir"`
			AutoStart      bool   `json:"auto_start"`
			MinimizeToTray bool   `json:"minimize_to_tray"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.TrimSpace(req.Dir) != "" {
			_ = applyPostInstallPrefs(strings.TrimSpace(req.Dir), req.AutoStart, req.MinimizeToTray)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		if wv != nil {
			wv.Dispatch(func() { wv.Terminate() })
		}
	})
	mux.HandleFunc("/api/close", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		if wv != nil {
			wv.Dispatch(func() { wv.Terminate() })
		}
	})

	go func() {
		_ = http.Serve(ln, mux)
	}()

	dataDir := filepath.Join(os.TempDir(), "neeo-vpn-setup-wv2")
	wv = webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  dataDir,
		WindowOptions: webview2.WindowOptions{
			Title:  "Установка Neeo VPN " + appVersion,
			Width:  560,
			Height: 370,
			Center: true,
		},
	})
	if wv == nil {
		target := defaultInstallDir()
		if err := performInstall(target, true, true, false); err != nil {
			showMessageBox(0, "Neeo VPN", "Ошибка установки:\n"+err.Error(), mbOK|mbIconError)
			return
		}
		_ = applyPostInstallPrefs(target, true, true)
		showMessageBox(0, "Neeo VPN", "Neeo VPN "+appVersion+" установлен:\n"+target, mbOK|mbIconInformation)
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

	wv.SetSize(560, 370, webview2.HintFixed)
	wv.Navigate("http://" + ln.Addr().String())
	wv.Run()
}

func performInstall(targetDir string, createShortcut bool, installPresets bool, isUpdate bool) error {
	// Stop running client cleanly if upgrading an existing installation
	_ = runHidden("taskkill.exe", "/F", "/IM", "neeo-vpn.exe")
	time.Sleep(450 * time.Millisecond)

	if err := os.MkdirAll(filepath.Join(targetDir, "data"), 0o755); err != nil {
		return err
	}
	var totalBytes int64
	if n, err := writeGzipAssetRetry(embeddedAppGz, filepath.Join(targetDir, "neeo-vpn.exe")); err != nil {
		return fmt.Errorf("neeo-vpn.exe: %w", err)
	} else {
		totalBytes += n
	}
	if n, err := writeGzipAssetRetry(embeddedWintunGz, filepath.Join(targetDir, "wintun.dll")); err != nil {
		return fmt.Errorf("wintun.dll: %w", err)
	} else {
		totalBytes += n
	}
	if n, err := writeGzipAssetRetry(embeddedCronetGz, filepath.Join(targetDir, "libcronet.dll")); err != nil {
		return fmt.Errorf("libcronet.dll: %w", err)
	} else {
		totalBytes += n
	}
	if n, err := writeGzipAssetRetry(embeddedUninstallGz, filepath.Join(targetDir, "uninstall.exe")); err != nil {
		return fmt.Errorf("uninstall.exe: %w", err)
	} else {
		totalBytes += n
	}
	if err := os.WriteFile(filepath.Join(targetDir, "neeo-vpn.ico"), embeddedIconICO, 0o644); err != nil {
		return fmt.Errorf("neeo-vpn.ico: %w", err)
	}
	totalBytes += int64(len(embeddedIconICO))

	launcherVbs := "Set sh = CreateObject(\"Shell.Application\")\r\n" +
		"dir = Left(WScript.ScriptFullName, InStrRev(WScript.ScriptFullName, \"\\\") - 1)\r\n" +
		"sh.ShellExecute dir & \"\\neeo-vpn.exe\", \"\", dir, \"runas\", 1\r\n"
	if err := os.WriteFile(filepath.Join(targetDir, "Launch Neeo VPN.vbs"), []byte(launcherVbs), 0o644); err != nil {
		return err
	}

	readmeTxt := "Neeo VPN " + appVersion + " (Windows x64)\r\n" +
		"==================================\r\n\r\n" +
		"Компоненты:\r\n" +
		"  - neeo-vpn.exe\r\n" +
		"  - wintun.dll\r\n" +
		"  - libcronet.dll\r\n" +
		"  - uninstall.exe\r\n"
	if err := os.WriteFile(filepath.Join(targetDir, "README.txt"), []byte(readmeTxt), 0o644); err != nil {
		return err
	}

	if installPresets && !isUpdate {
		if err := applyRFPresets(filepath.Join(targetDir, "data", "user_config.json")); err != nil {
			return fmt.Errorf("установка пресетов: %w", err)
		}
	}

	_ = createStartMenuShortcuts(targetDir)
	if createShortcut && !isUpdate {
		_ = createDesktopShortcut(targetDir)
	}
	_ = registerWindowsUninstall(targetDir, totalBytes)

	const shcneAssocChanged = 0x08000000
	const shcnfIDList = 0x0000
	_, _, _ = procSHChangeNotify.Call(shcneAssocChanged, shcnfIDList, 0, 0)
	return nil
}

// applyPostInstallPrefs persists auto_start and minimize_to_tray into data/user_config.json
// and registers/removes Windows login autostart accordingly.
func applyPostInstallPrefs(targetDir string, autoStart bool, minimizeToTray bool) error {
	cfgPath := filepath.Join(targetDir, "data", "user_config.json")
	doc := map[string]any{}
	if existing, err := os.ReadFile(cfgPath); err == nil && len(bytes.TrimSpace(existing)) > 0 {
		_ = json.Unmarshal(existing, &doc)
	}
	doc["auto_start"] = autoStart
	doc["minimize_to_tray"] = minimizeToTray
	if _, ok := doc["auto_check_updates"]; !ok {
		doc["auto_check_updates"] = true
	}
	if _, ok := doc["update_check_interval"]; !ok {
		doc["update_check_interval"] = "daily"
	}
	if _, ok := doc["sub_refresh_hours"]; !ok {
		doc["sub_refresh_hours"] = 24
	}
	if _, ok := doc["conf_refresh_hours"]; !ok {
		doc["conf_refresh_hours"] = 24
	}
	if _, ok := doc["geo_refresh_hours"]; !ok {
		doc["geo_refresh_hours"] = 24
	}
	if _, ok := doc["log_retention_days"]; !ok {
		doc["log_retention_days"] = 7
	}
	if _, ok := doc["default_ping_mode"]; !ok {
		doc["default_ping_mode"] = "tcp"
	}
	if _, ok := doc["theme"]; !ok {
		doc["theme"] = "light"
	}
	if _, ok := doc["clash_api_addr"]; !ok {
		doc["clash_api_addr"] = "127.0.0.1:9090"
	}

	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	tmp := cfgPath + ".tmp"
	if err := os.WriteFile(tmp, out, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, cfgPath); err != nil {
		return err
	}

	applyWindowsAutoStart(filepath.Join(targetDir, "neeo-vpn.exe"), autoStart)
	return nil
}

func applyWindowsAutoStart(exePath string, enabled bool) {
	const taskName = "NeeoVPNAutoStart"
	const regKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
	const regVal = "NeeoVPN"

	if !enabled {
		_ = runHidden("schtasks.exe", "/Delete", "/TN", taskName, "/F")
		_ = runHidden("reg.exe", "delete", regKey, "/v", regVal, "/f")
		return
	}
	taskCmd := fmt.Sprintf(`"%s" --minimized`, exePath)
	if runHidden("schtasks.exe", "/Create", "/TN", taskName, "/TR", taskCmd, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F") == nil {
		_ = runHidden("reg.exe", "delete", regKey, "/v", regVal, "/f")
		return
	}
	if runHidden("schtasks.exe", "/Create", "/TN", taskName, "/TR", taskCmd, "/SC", "ONLOGON", "/F") == nil {
		_ = runHidden("reg.exe", "delete", regKey, "/v", regVal, "/f")
		return
	}
	_ = runHidden("reg.exe", "add", regKey, "/v", regVal, "/t", "REG_SZ", "/d", taskCmd, "/f")
}

// applyRFPresets writes or merges the two RU-NET .conf presets + GeoLite2 Country & ASN URLs
// into data/user_config.json without touching subscriptions or existing user customizations.
func applyRFPresets(cfgPath string) error {
	presetProfiles := []map[string]any{
		{
			"id":     "preset-ru-net",
			"name":   "RU-NET",
			"source": presetConfRuNetURL,
		},
		{
			"id":     "preset-ru-net-allvpn",
			"name":   "RU-NET allVPN",
			"source": presetConfRuAllVPNURL,
		},
	}

	doc := map[string]any{}
	if existing, err := os.ReadFile(cfgPath); err == nil && len(bytes.TrimSpace(existing)) > 0 {
		_ = json.Unmarshal(existing, &doc)
	}

	if _, ok := doc["subscription_urls"]; !ok {
		doc["subscription_urls"] = []string{}
	}
	if _, ok := doc["manual_node_uris"]; !ok {
		doc["manual_node_uris"] = []string{}
	}

	var configs []any
	if rawList, ok := doc["configs"].([]any); ok {
		configs = rawList
	}
	existingSources := map[string]bool{}
	for _, item := range configs {
		if m, ok := item.(map[string]any); ok {
			if src, ok := m["source"].(string); ok && strings.TrimSpace(src) != "" {
				existingSources[strings.TrimSpace(src)] = true
			}
		}
	}
	for _, prof := range presetProfiles {
		src := prof["source"].(string)
		if !existingSources[src] {
			configs = append(configs, prof)
		}
	}
	doc["configs"] = configs

	if activeID, _ := doc["active_config_id"].(string); strings.TrimSpace(activeID) == "" {
		doc["active_config_id"] = "preset-ru-net"
	}
	if mode, _ := doc["routing_mode"].(string); strings.TrimSpace(mode) == "" {
		doc["routing_mode"] = "config"
	}
	if u, _ := doc["country_mmdb_url"].(string); strings.TrimSpace(u) == "" {
		doc["country_mmdb_url"] = presetCountryMMDBURL
	}
	if u, _ := doc["asn_mmdb_url"].(string); strings.TrimSpace(u) == "" {
		doc["asn_mmdb_url"] = presetASNMMDBURL
	}
	if _, ok := doc["sub_refresh_hours"]; !ok {
		doc["sub_refresh_hours"] = 24
	}
	if _, ok := doc["conf_refresh_hours"]; !ok {
		doc["conf_refresh_hours"] = 24
	}
	if _, ok := doc["geo_refresh_hours"]; !ok {
		doc["geo_refresh_hours"] = 24
	}
	if _, ok := doc["log_retention_days"]; !ok {
		doc["log_retention_days"] = 7
	}
	if _, ok := doc["default_ping_mode"]; !ok {
		doc["default_ping_mode"] = "tcp"
	}
	if _, ok := doc["minimize_to_tray"]; !ok {
		doc["minimize_to_tray"] = true
	}
	if _, ok := doc["auto_check_updates"]; !ok {
		doc["auto_check_updates"] = true
	}
	if _, ok := doc["update_check_interval"]; !ok {
		doc["update_check_interval"] = "daily"
	}
	if _, ok := doc["theme"]; !ok {
		doc["theme"] = "light"
	}
	if _, ok := doc["clash_api_addr"]; !ok {
		doc["clash_api_addr"] = "127.0.0.1:9090"
	}

	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	tmp := cfgPath + ".tmp"
	if err := os.WriteFile(tmp, out, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, cfgPath)
}

func registerWindowsUninstall(targetDir string, totalBytes int64) error {
	regKey := `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\NeeoVPN`
	uninstallExe := filepath.Join(targetDir, "uninstall.exe")
	iconPath := filepath.Join(targetDir, "neeo-vpn.ico")
	sizeKB := totalBytes / 1024
	if sizeKB < 1024 {
		sizeKB = 60000
	}

	entries := [][]string{
		{"add", regKey, "/v", "DisplayName", "/t", "REG_SZ", "/d", "Neeo VPN", "/f"},
		{"add", regKey, "/v", "DisplayVersion", "/t", "REG_SZ", "/d", appVersion, "/f"},
		{"add", regKey, "/v", "Publisher", "/t", "REG_SZ", "/d", appPublisher, "/f"},
		{"add", regKey, "/v", "DisplayIcon", "/t", "REG_SZ", "/d", iconPath, "/f"},
		{"add", regKey, "/v", "InstallLocation", "/t", "REG_SZ", "/d", targetDir, "/f"},
		{"add", regKey, "/v", "UninstallString", "/t", "REG_SZ", "/d", fmt.Sprintf(`"%s"`, uninstallExe), "/f"},
		{"add", regKey, "/v", "QuietUninstallString", "/t", "REG_SZ", "/d", fmt.Sprintf(`"%s" --silent`, uninstallExe), "/f"},
		{"add", regKey, "/v", "URLInfoAbout", "/t", "REG_SZ", "/d", appProjectURL, "/f"},
		{"add", regKey, "/v", "EstimatedSize", "/t", "REG_DWORD", "/d", fmt.Sprintf("%d", sizeKB), "/f"},
		{"add", regKey, "/v", "NoModify", "/t", "REG_DWORD", "/d", "1", "/f"},
		{"add", regKey, "/v", "NoRepair", "/t", "REG_DWORD", "/d", "1", "/f"},
	}
	for _, args := range entries {
		if err := runHidden("reg.exe", args...); err != nil {
			return err
		}
	}
	return nil
}

func relaunchElevated(hwnd syscall.Handle, targetDir string, createShortcut bool, installPresets bool) bool {
	selfExe, err := os.Executable()
	if err != nil {
		return false
	}
	args := fmt.Sprintf(`--install-dir "%s"`, targetDir)
	if !createShortcut {
		args += " --no-shortcut"
	}
	if !installPresets {
		args += " --no-presets"
	}
	ret, _, _ := procShellExecuteW.Call(
		uintptr(hwnd),
		uintptr(unsafe.Pointer(mustUTF16Ptr("runas"))),
		uintptr(unsafe.Pointer(mustUTF16Ptr(selfExe))),
		uintptr(unsafe.Pointer(mustUTF16Ptr(args))),
		0,
		swShowNormal,
	)
	return ret > 32
}

func writeGzipAssetRetry(gzData []byte, dstPath string) (int64, error) {
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		n, err := writeGzipAsset(gzData, dstPath)
		if err == nil {
			return n, nil
		}
		lastErr = err
		time.Sleep(350 * time.Millisecond)
	}
	return 0, lastErr
}

func writeGzipAsset(gzData []byte, dstPath string) (int64, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		return 0, err
	}
	defer zr.Close()

	tmp := dstPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(f, zr)
	if err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return 0, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	if err := os.Rename(tmp, dstPath); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	return n, nil
}

func createDesktopShortcut(targetDir string) error {
	ps := fmt.Sprintf(
		`$ws = New-Object -ComObject WScript.Shell; `+
			`$lnk = $ws.CreateShortcut((Join-Path ([Environment]::GetFolderPath('Desktop')) 'Neeo VPN.lnk')); `+
			`$lnk.TargetPath = 'wscript.exe'; `+
			`$lnk.Arguments = '"%s"'; `+
			`$lnk.WorkingDirectory = '%s'; `+
			`$lnk.IconLocation = '%s,0'; `+
			`$lnk.Description = 'Neeo VPN'; `+
			`$lnk.Save()`,
		psEscape(filepath.Join(targetDir, "Launch Neeo VPN.vbs")),
		psEscape(targetDir),
		psEscape(filepath.Join(targetDir, "neeo-vpn.ico")),
	)
	return runHidden("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps)
}

func createStartMenuShortcuts(targetDir string) error {
	ps := fmt.Sprintf(
		`$sm = Join-Path ([Environment]::GetFolderPath('Programs')) 'Neeo VPN'; `+
			`New-Item -ItemType Directory -Force -Path $sm | Out-Null; `+
			`$ws = New-Object -ComObject WScript.Shell; `+
			`$app = $ws.CreateShortcut((Join-Path $sm 'Neeo VPN.lnk')); `+
			`$app.TargetPath = 'wscript.exe'; `+
			`$app.Arguments = '"%s"'; `+
			`$app.WorkingDirectory = '%s'; `+
			`$app.IconLocation = '%s,0'; `+
			`$app.Description = 'Neeo VPN'; `+
			`$app.Save(); `+
			`$un = $ws.CreateShortcut((Join-Path $sm 'Удалить Neeo VPN.lnk')); `+
			`$un.TargetPath = '%s'; `+
			`$un.WorkingDirectory = '%s'; `+
			`$un.IconLocation = '%s,0'; `+
			`$un.Description = 'Удалить Neeo VPN'; `+
			`$un.Save()`,
		psEscape(filepath.Join(targetDir, "Launch Neeo VPN.vbs")),
		psEscape(targetDir),
		psEscape(filepath.Join(targetDir, "neeo-vpn.ico")),
		psEscape(filepath.Join(targetDir, "uninstall.exe")),
		psEscape(targetDir),
		psEscape(filepath.Join(targetDir, "neeo-vpn.ico")),
	)
	return runHidden("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps)
}

func psEscape(s string) string {
	return strings.ReplaceAll(s, `'`, `''`)
}

func runHidden(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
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
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		return filepath.Join(localAppData, "NeeoVPN")
	}
	return `C:\NeeoVPN`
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
      <h1>Установка Neeo VPN</h1>
      <span class="ver" id="verTag">v0.5.2</span>
    </div>
  </div>

  <!-- Step 1: Install Options -->
  <div class="card" id="stepInstall">
    <label class="fld-lbl" for="dirInput">Папка установки</label>
    <div class="path-row">
      <input id="dirInput" type="text" placeholder="C:\Users\...\AppData\Local\NeeoVPN" />
      <button class="btn sec" id="browseBtn" onclick="doBrowse()">Обзор...</button>
    </div>

    <div class="opts">
      <label class="toggle">
        <input id="chkShortcut" type="checkbox" checked />
        <span>Создать ярлык на рабочем столе</span>
      </label>
      <label class="toggle">
        <input id="chkPresets" type="checkbox" checked />
        <span>Установить пресеты для РФ</span>
      </label>
    </div>

    <div class="progress-wrap" id="progWrap">
      <div class="bar-bg"><div class="bar-fill" id="barFill"></div></div>
      <div class="status" id="statusText">Установка...</div>
    </div>
  </div>

  <!-- Step 2: Post-Install Preferences before Closing -->
  <div class="card" id="stepDone" style="display:none;">
    <div class="done-title">Установлено</div>
    <div class="done-path" id="donePath"></div>
    <div class="opts">
      <label class="toggle">
        <input id="chkPostAutoStart" type="checkbox" checked />
        <span>Запускать вместе с загрузкой Windows</span>
      </label>
      <label class="toggle">
        <input id="chkPostTray" type="checkbox" checked />
        <span>Не закрывать приложение при закрытии окна</span>
      </label>
    </div>
  </div>

  <div class="foot" id="footPre">
    <button class="btn sec" onclick="doClose()">Отмена</button>
    <button class="btn" id="installBtn" onclick="doInstall()">Установить</button>
  </div>
  <div class="foot" id="footDone" style="display:none;">
    <button class="btn" id="finishBtn" onclick="doFinishAndClose()">Закрыть</button>
  </div>
</div>

<script>
let installedDir = '';

fetch('/api/defaults').then(r=>r.json()).then(d => {
  document.getElementById('dirInput').value = d.default_dir || '';
  if (d.version) document.getElementById('verTag').textContent = 'v' + d.version;
});

async function doBrowse() {
  const r = await fetch('/api/browse').then(x=>x.json());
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
  st.textContent = 'Установка...';
  fill.style.width = '55%';

  try {
    const res = await fetch('/api/install', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({ dir, shortcut, presets })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Ошибка установки');
    if (data.elevated) {
      st.textContent = 'Запуск с правами администратора...';
      return;
    }
    installedDir = data.dir;
    fill.style.width = '100%';
    document.getElementById('donePath').textContent = installedDir;
    document.getElementById('stepInstall').style.display = 'none';
    document.getElementById('stepDone').style.display = 'block';
    document.getElementById('footPre').style.display = 'none';
    document.getElementById('footDone').style.display = 'flex';
  } catch (e) {
    fill.style.width = '0%';
    st.className = 'status err';
    st.textContent = 'Ошибка: ' + e.message;
    btn.disabled = false;
    document.getElementById('browseBtn').disabled = false;
  }
}

async function doFinishAndClose() {
  const btn = document.getElementById('finishBtn');
  btn.disabled = true;
  try {
    await fetch('/api/post-install', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({
        dir: installedDir,
        auto_start: document.getElementById('chkPostAutoStart').checked,
        minimize_to_tray: document.getElementById('chkPostTray').checked
      })
    });
  } catch (_) {
    await fetch('/api/close');
  }
}

async function doClose() {
  await fetch('/api/close');
}
</script>
</body>
</html>`
