//go:build windows

package runner

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/jchv/go-webview2"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
)

var (
	kernel32Win               = syscall.NewLazyDLL("kernel32.dll")
	user32Win                 = syscall.NewLazyDLL("user32.dll")
	shell32Win                = syscall.NewLazyDLL("shell32.dll")
	dwmapi                    = syscall.NewLazyDLL("dwmapi.dll")
	procGetModuleHandleW      = kernel32Win.NewProc("GetModuleHandleW")
	procLoadImageW            = user32Win.NewProc("LoadImageW")
	procGetSystemMetrics      = user32Win.NewProc("GetSystemMetrics")
	procSendMessageW          = user32Win.NewProc("SendMessageW")
	procShowWindow            = user32Win.NewProc("ShowWindow")
	procSetForegroundWindow   = user32Win.NewProc("SetForegroundWindow")
	procRegisterClassExW      = user32Win.NewProc("RegisterClassExW")
	procCreateWindowExW       = user32Win.NewProc("CreateWindowExW")
	procDefWindowProcW        = user32Win.NewProc("DefWindowProcW")
	procSetWindowLongPtrW     = user32Win.NewProc("SetWindowLongPtrW")
	procCallWindowProcW       = user32Win.NewProc("CallWindowProcW")
	procGetMessageW           = user32Win.NewProc("GetMessageW")
	procTranslateMessage      = user32Win.NewProc("TranslateMessage")
	procDispatchMessageW      = user32Win.NewProc("DispatchMessageW")
	procPostMessageW          = user32Win.NewProc("PostMessageW")
	procDestroyWindow         = user32Win.NewProc("DestroyWindow")
	procPostQuitMessage       = user32Win.NewProc("PostQuitMessage")
	procCreatePopupMenu       = user32Win.NewProc("CreatePopupMenu")
	procAppendMenuW           = user32Win.NewProc("AppendMenuW")
	procTrackPopupMenu        = user32Win.NewProc("TrackPopupMenu")
	procDestroyMenu           = user32Win.NewProc("DestroyMenu")
	procGetCursorPos          = user32Win.NewProc("GetCursorPos")
	procShellNotifyIconW      = shell32Win.NewProc("Shell_NotifyIconW")
	procDwmSetWindowAttribute = dwmapi.NewProc("DwmSetWindowAttribute")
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
	wmLButtonUp               = 0x0202
	wmLButtonDbl              = 0x0203
	wmRButtonUp               = 0x0205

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

// LaunchDesktopWindow starts the local API and opens a native Windows WebView2 window
// with the embedded Neeo VPN logo in the titlebar, taskbar, and dynamic status system tray.
func LaunchDesktopWindow(ctx context.Context, mgr *Manager, startMinimized bool) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen local ui api: %w", err)
	}
	addr := ln.Addr().String()

	srvCtx, cancelSrv := context.WithCancel(ctx)
	defer cancelSrv()

	go func() {
		_ = ServeOnListener(srvCtx, mgr, ln)
	}()

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: !startMinimized,
		DataPath:  filepath.Join(mgr.DataDir(), "webview2"),
		WindowOptions: webview2.WindowOptions{
			Title:  "Neeo VPN",
			Width:  1160,
			Height: 760,
			Center: true,
		},
	})
	if w == nil {
		tryOpenBrowser("http://" + addr)
		<-ctx.Done()
		_, _ = mgr.Stop()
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

	if hwnd != 0 {
		applyTitlebarTheme(hwnd, mgr.GetConfig().Theme)
		if hIconApp != 0 {
			_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconBig, uintptr(hIconApp))
			_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconSmall, uintptr(hIconApp))
		}

		closeInterceptCB = syscall.NewCallback(func(h syscall.Handle, msg uint32, wParam, lParam uintptr) uintptr {
			if msg == wmClose && !forceExit.Load() && mgr.GetConfig().MinimizeToTray {
				_, _, _ = procShowWindow.Call(uintptr(h), swHide)
				return 0
			}
			ret, _, _ := procCallWindowProcW.Call(origWndProc, uintptr(h), uintptr(msg), wParam, lParam)
			return ret
		})
		origWndProc, _, _ = procSetWindowLongPtrW.Call(hwnd, gwlpWndProc, closeInterceptCB)
	}

	mgr.SetThemeCallback(func(theme string) {
		if hwnd != 0 {
			w.Dispatch(func() {
				applyTitlebarTheme(hwnd, theme)
			})
		}
	})

	exitApp := func() {
		forceExit.Store(true)
		w.Dispatch(func() { w.Terminate() })
	}
	mgr.SetExitCallback(exitApp)

	openAbout := func() {
		w.Dispatch(func() {
			w.Eval("if (typeof openAboutModal === 'function') openAboutModal();")
		})
	}

	updateTray, stopTray := startTrayIcon(syscall.Handle(hwnd), mgr, hIconTrayOn, hIconTrayOff, openAbout, exitApp)
	defer stopTray()

	mgr.SetStatusCallback(func(_ engine.StatusSnapshot, _ UserConfig) {
		updateTray()
	})
	updateTray()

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
	_, _ = mgr.Stop()
	return nil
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

func formatTrayTooltip(st engine.StatusSnapshot, cfg UserConfig, busy bool) string {
	node := strings.TrimSpace(st.ActiveNodeName)
	if node == "" {
		node = strings.TrimSpace(cfg.ActiveNodeName)
	}
	mode := strings.ToUpper(strings.TrimSpace(cfg.RoutingMode))
	if mode == "" {
		mode = "CONFIG"
	}

	var tip string
	switch {
	case busy:
		tip = "Neeo VPN — Переключение..."
	case st.State == engine.StateConnected:
		if node != "" {
			tip = fmt.Sprintf("Neeo VPN — Подключено\n%s (%s)", node, mode)
		} else {
			tip = fmt.Sprintf("Neeo VPN — Подключено (%s)", mode)
		}
	case st.State == engine.StateError:
		tip = "Neeo VPN — Ошибка подключения"
	default:
		if node != "" {
			tip = fmt.Sprintf("Neeo VPN — Отключено\nСервер: %s", node)
		} else {
			tip = "Neeo VPN — Отключено"
		}
	}
	return tip
}

func setNotifyTip(nid *notifyIconDataW, tip string) {
	for i := range nid.szTip {
		nid.szTip[i] = 0
	}
	u16, err := syscall.UTF16FromString(tip)
	if err != nil {
		return
	}
	// Reserve the last uint16 for null terminator (max 127 UTF-16 code units).
	maxLen := len(nid.szTip) - 1
	if len(u16) > maxLen {
		u16 = u16[:maxLen]
	}
	copy(nid.szTip[:], u16)
}

func startTrayIcon(mainHwnd syscall.Handle, mgr *Manager, hIconOn, hIconOff syscall.Handle, onAbout func(), onExit func()) (updateFn func(), stopFn func()) {
	if (hIconOn == 0 && hIconOff == 0) || mainHwnd == 0 {
		return func() {}, func() {}
	}
	ready := make(chan syscall.Handle, 1)
	var trayBusy atomic.Bool

	go func() {
		runtime.LockOSThread()
		hInstPtr, _, _ := procGetModuleHandleW.Call(0)
		hInst := syscall.Handle(hInstPtr)
		clsName, _ := syscall.UTF16PtrFromString("NeeoVPNTrayHost")

		var trayHwnd syscall.Handle
		var nid notifyIconDataW

		syncTrayVisuals := func() {
			st, _, _ := mgr.Status()
			cfg := mgr.GetConfig()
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
			case wmAppTrayUpdate:
				syncTrayVisuals()
				return 0
			case wmAppTray:
				switch uint32(lParam) {
				case wmLButtonUp, wmLButtonDbl:
					showMainWindow()
				case wmRButtonUp:
					st, _, _ := mgr.Status()
					cfg := mgr.GetConfig()
					busy := trayBusy.Load()
					mode := strings.ToUpper(strings.TrimSpace(cfg.RoutingMode))
					if mode == "" {
						mode = "CONFIG"
					}

					statusLabel := "Статус: Отключено"
					toggleLabel := "Подключить VPN"
					toggleFlags := uintptr(mfString)
					if busy {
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

					menu, _, _ := procCreatePopupMenu.Call()
					sStatus, _ := syscall.UTF16PtrFromString(statusLabel)
					sToggle, _ := syscall.UTF16PtrFromString(toggleLabel)
					sShow, _ := syscall.UTF16PtrFromString("Открыть Neeo VPN")
					sAbout, _ := syscall.UTF16PtrFromString("О программе")
					sExit, _ := syscall.UTF16PtrFromString("Выход")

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
							st, _, _ := mgr.Status()
							if st.State == engine.StateConnected {
								_, _ = mgr.Stop()
							} else {
								_, _ = mgr.Start(context.Background())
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

		st, _, _ := mgr.Status()
		cfg := mgr.GetConfig()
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
