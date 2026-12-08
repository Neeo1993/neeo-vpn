//go:build windows

package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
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

const appVersion = "0.5.0"

//go:embed logo_mark.png
var embeddedLogoMarkPNG []byte

var (
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	user32               = syscall.NewLazyDLL("user32.dll")
	shell32              = syscall.NewLazyDLL("shell32.dll")
	ole32                = syscall.NewLazyDLL("ole32.dll")
	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
	procLoadImageW       = user32.NewProc("LoadImageW")
	procSendMessageW     = user32.NewProc("SendMessageW")
	procMessageBoxW      = user32.NewProc("MessageBoxW")
	procShellExecuteW    = shell32.NewProc("ShellExecuteW")
	procSHChangeNotify   = shell32.NewProc("SHChangeNotify")
	procCoInitializeEx   = ole32.NewProc("CoInitializeEx")
	procCoUninitialize   = ole32.NewProc("CoUninitialize")
)

const (
	mbOK              = 0x00000000
	mbYesNo           = 0x00000004
	mbIconError       = 0x00000010
	mbIconQuestion    = 0x00000020
	mbIconInformation = 0x00000040
	idYes             = 6
	swShowNormal      = 1

	wmSetIcon     = 0x0080
	iconSmall     = 0
	iconBig       = 1
	imageIcon     = 1
	lrDefaultSize = 0x00000040
	lrShared      = 0x00008000
)

func main() {
	runtime.LockOSThread()
	_, _, _ = procCoInitializeEx.Call(0, 0x2)
	defer procCoUninitialize.Call()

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
		scheduleSelfDelete(installDir, exePath, removeDataArg)
		return
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		runFallbackDialog(installDir, exePath)
		return
	}
	defer ln.Close()

	var ownerHWND syscall.Handle
	var wv webview2.WebView
	var didUninstall bool
	var removedData bool

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(uninstallerHTML))
	})
	mux.HandleFunc("/assets/logo-mark.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(embeddedLogoMarkPNG)
	})
	mux.HandleFunc("/api/info", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"dir":     installDir,
			"version": appVersion,
		})
	})
	mux.HandleFunc("/api/uninstall", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RemoveData bool `json:"remove_data"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if err := performUninstall(installDir, exePath, req.RemoveData); err != nil {
			if os.IsPermission(err) && relaunchElevated(ownerHWND, exePath, req.RemoveData) {
				writeJSON(w, http.StatusOK, map[string]any{"elevated": true})
				if wv != nil {
					wv.Dispatch(func() { wv.Terminate() })
				}
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		didUninstall = true
		removedData = req.RemoveData
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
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

	dataDir := filepath.Join(os.TempDir(), "neeo-vpn-uninstall-wv2")
	wv = webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  dataDir,
		WindowOptions: webview2.WindowOptions{
			Title:  "Удаление Neeo VPN",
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

	wv.SetSize(520, 330, webview2.HintFixed)
	wv.Navigate("http://" + ln.Addr().String())
	wv.Run()

	if didUninstall {
		scheduleSelfDelete(installDir, exePath, removedData)
	}
}

func runFallbackDialog(installDir, exePath string) {
	msg := fmt.Sprintf("Удалить Neeo VPN из папки:\n%s?", installDir)
	if showMessageBox(0, "Удаление Neeo VPN", msg, mbYesNo|mbIconQuestion) != idYes {
		return
	}
	if err := performUninstall(installDir, exePath, false); err != nil {
		showMessageBox(0, "Удаление Neeo VPN", "Ошибка удаления:\n"+err.Error(), mbOK|mbIconError)
		return
	}
	scheduleSelfDelete(installDir, exePath, false)
	showMessageBox(0, "Удаление Neeo VPN", "Neeo VPN успешно удалён.", mbOK|mbIconInformation)
}

func performUninstall(installDir, selfExe string, removeData bool) error {
	// 1. Stop running client so DLLs and exe can be deleted cleanly
	_ = runHidden("taskkill.exe", "/F", "/IM", "neeo-vpn.exe")
	time.Sleep(450 * time.Millisecond)

	// 2. Remove Windows autostart task & Run registry fallback
	_ = runHidden("schtasks.exe", "/Delete", "/TN", "NeeoVPNAutoStart", "/F")
	_ = runHidden("reg.exe", "delete", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "/v", "NeeoVPN", "/f")

	// 3. Remove Windows Apps & Features registration
	_ = runHidden("reg.exe", "delete", `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\NeeoVPN`, "/f")
	_ = runHidden("reg.exe", "delete", `HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\NeeoVPN`, "/f")

	// 4. Remove Desktop & Start Menu shortcuts (resolve via PowerShell to handle OneDrive redirected Desktop)
	psCleanup := `$desk = [Environment]::GetFolderPath('Desktop'); ` +
		`Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $desk 'Neeo VPN.lnk'); ` +
		`$sm = Join-Path ([Environment]::GetFolderPath('Programs')) 'Neeo VPN'; ` +
		`Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $sm`
	_ = runHidden("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", psCleanup)

	// 5. Remove installed application binaries and helper files
	appFiles := []string{
		"neeo-vpn.exe",
		"wintun.dll",
		"libcronet.dll",
		"neeo-vpn.ico",
		"Launch Neeo VPN.vbs",
		"README.txt",
	}
	for _, f := range appFiles {
		p := filepath.Join(installDir, f)
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("не удалось удалить %s: %w", f, err)
		}
	}

	// 6. Optionally remove user data directory (user_config.json, caches, webview2)
	if removeData {
		dataPath := filepath.Join(installDir, "data")
		if err := os.RemoveAll(dataPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("не удалось удалить папку data: %w", err)
		}
	}

	// 7. Refresh Windows Explorer shell icon/shortcut cache
	const shcneAssocChanged = 0x08000000
	const shcnfIDList = 0x0000
	_, _, _ = procSHChangeNotify.Call(shcneAssocChanged, shcnfIDList, 0, 0)

	_ = selfExe
	return nil
}

func scheduleSelfDelete(installDir, selfExe string, removeDir bool) {
	// Spawn detached hidden cmd.exe that waits briefly for this process to exit,
	// deletes uninstall.exe, and removes installDir (recursively only when removeDir=true, otherwise only if empty).
	rmDirCmd := fmt.Sprintf(`rmdir "%s" 2>nul`, installDir)
	if removeDir {
		rmDirCmd = fmt.Sprintf(`rmdir /S /Q "%s" 2>nul`, installDir)
	}
	script := fmt.Sprintf(`ping 127.0.0.1 -n 3 >nul & del /F /Q "%s" 2>nul & %s`, selfExe, rmDirCmd)
	cmd := exec.Command("cmd.exe", "/C", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Start()
}

func relaunchElevated(hwnd syscall.Handle, selfExe string, removeData bool) bool {
	args := "--silent"
	if removeData {
		args += " --remove-data"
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

func runHidden(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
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
  .head { display: flex; align-items: center; gap: 16px; }
  .head img {
    width: 44px; height: 44px; border-radius: 10px;
    border: 1px solid var(--border); background: #fff; flex-shrink: 0;
  }
  h1 { margin: 0; font-size: 18px; font-weight: 600; letter-spacing: -0.02em; line-height: 1.25; }
  .sub { margin-top: 4px; font-size: 13px; color: var(--text-2); line-height: 1.4; }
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
    display: flex; align-items: flex-start; gap: 8px; margin-top: 14px;
    font-size: 13px; color: var(--text); cursor: pointer; line-height: 1.4;
  }
  .toggle input { width: 16px; height: 16px; margin-top: 1px; accent-color: var(--danger); cursor: pointer; flex-shrink: 0; }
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
    <div>
      <h1>Удаление Neeo VPN</h1>
      <div class="sub">Будут удалены программа, ярлыки, автозапуск и запись в системе</div>
    </div>
  </div>

  <div class="card">
    <div class="path" id="dirPath">...</div>
    <label class="toggle">
      <input id="chkData" type="checkbox" />
      <span>Удалить также настройки, подписки, конфиги и кэш (папка data)</span>
    </label>
    <div class="status" id="st"></div>
  </div>

  <div class="foot" id="footPre">
    <button class="btn sec" onclick="doClose()">Отмена</button>
    <button class="btn danger" id="delBtn" onclick="doUninstall()">Удалить</button>
  </div>
  <div class="foot" id="footDone" style="display:none;">
    <button class="btn accent" onclick="doClose()">Закрыть</button>
  </div>
</div>
<script>
fetch('/api/info').then(r=>r.json()).then(d => {
  document.getElementById('dirPath').textContent = d.dir || '';
});
async function doUninstall() {
  const btn = document.getElementById('delBtn');
  const st = document.getElementById('st');
  const removeData = document.getElementById('chkData').checked;
  btn.disabled = true;
  st.className = 'status busy';
  st.textContent = 'Удаление Neeo VPN...';
  try {
    const res = await fetch('/api/uninstall', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ remove_data: removeData })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Ошибка удаления');
    if (data.elevated) {
      st.textContent = 'Продолжение удаления с правами администратора...';
      return;
    }
    st.className = 'status ok';
    st.textContent = 'Neeo VPN успешно удалён';
    document.getElementById('footPre').style.display = 'none';
    document.getElementById('footDone').style.display = 'flex';
  } catch (e) {
    st.className = 'status err';
    st.textContent = 'Ошибка: ' + e.message;
    btn.disabled = false;
  }
}
async function doClose() {
  await fetch('/api/close');
}
</script>
</body>
</html>`
