//go:build android

package main

/*
#include <stdlib.h>
#include "jni_bridge.h"
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"unsafe"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/runner"
)

var (
	coreMu     sync.Mutex
	coreMgr    *runner.Manager
	corePlat   *androidPlatform
	coreCancel context.CancelFunc
	coreUIURL  string
)

//export goStartCore
func goStartCore(cDataDir *C.char) *C.char {
	dataDir := C.GoString(cDataDir)

	coreMu.Lock()
	defer coreMu.Unlock()

	if coreMgr != nil && coreUIURL != "" {
		return C.CString(coreUIURL)
	}

	// Ensure working directory is writable app storage (Android default cwd "/" is read-only).
	_ = os.MkdirAll(dataDir, 0o755)
	_ = os.Chdir(dataDir)

	mgr, err := runner.NewManager(dataDir, nil)
	if err != nil {
		return C.CString("ERROR:init manager: " + err.Error())
	}

	plat := newAndroidPlatform()
	mgr.Orchestrator().SetPlatformInterface(plat)
	mgr.Orchestrator().SetSocketProtector(func(fd int) error {
		return plat.AutoDetectInterfaceControl(fd)
	})

	mgr.SetAndroidHooks(&runner.AndroidHooks{
		GetSystemDNS: func() string {
			cRes := C.android_get_system_dns()
			if cRes == nil {
				return ""
			}
			s := C.GoString(cRes)
			C.free(unsafe.Pointer(cRes))
			return strings.TrimSpace(s)
		},
		BeforeStart: func(ctx context.Context) error {
			cErr := C.android_before_start()
			if cErr == nil {
				return nil
			}
			msg := strings.TrimSpace(C.GoString(cErr))
			C.free(unsafe.Pointer(cErr))
			if msg != "" {
				return errors.New(msg)
			}
			return nil
		},
		AfterStop: func() {
			C.android_close_tun()
		},
		OpenExternalURL: func(u string) {
			cURL := C.CString(u)
			C.android_open_external_url(cURL)
			C.free(unsafe.Pointer(cURL))
		},
		ListApps: func() ([]runner.AndroidAppInfo, error) {
			cRes := C.android_list_apps_json()
			if cRes == nil {
				return []runner.AndroidAppInfo{}, nil
			}
			raw := C.GoString(cRes)
			C.free(unsafe.Pointer(cRes))
			if raw == "" {
				return []runner.AndroidAppInfo{}, nil
			}
			var apps []runner.AndroidAppInfo
			if err := json.Unmarshal([]byte(raw), &apps); err != nil {
				return nil, err
			}
			return apps, nil
		},
		OpenVPNSettings: func() {
			C.android_open_vpn_settings()
		},
		InstallAPK: func(apkPath string) error {
			cPath := C.CString(apkPath)
			cErr := C.android_install_apk(cPath)
			C.free(unsafe.Pointer(cPath))
			if cErr == nil {
				return nil
			}
			msg := strings.TrimSpace(C.GoString(cErr))
			C.free(unsafe.Pointer(cErr))
			if msg != "" {
				return errors.New(msg)
			}
			return nil
		},
	})

	mgr.SetStatusCallback(func(st engine.StatusSnapshot, cfg runner.UserConfig) {
		nodeName := st.ActiveNodeName
		if nodeName == "" {
			nodeName = cfg.ActiveNodeName
		}
		mode := strings.ToUpper(strings.TrimSpace(cfg.RoutingMode))
		if mode == "" {
			mode = "CONFIG"
		}
		cSt := C.CString(string(st.State))
		cNd := C.CString(nodeName)
		cMd := C.CString(mode)
		C.android_on_status_changed(cSt, cNd, cMd)
		C.free(unsafe.Pointer(cSt))
		C.free(unsafe.Pointer(cNd))
		C.free(unsafe.Pointer(cMd))
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		mgr.Close()
		return C.CString("ERROR:listen ui: " + err.Error())
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_ = runner.ServeOnListener(ctx, mgr, ln)
	}()

	coreMgr = mgr
	corePlat = plat
	coreCancel = cancel
	coreUIURL = fmt.Sprintf("http://%s", ln.Addr().String())
	return C.CString(coreUIURL)
}

//export goStartVpn
func goStartVpn() *C.char {
	coreMu.Lock()
	mgr := coreMgr
	coreMu.Unlock()
	if mgr == nil {
		return C.CString("ядро не инициализировано")
	}
	if _, err := mgr.Start(context.Background()); err != nil {
		return C.CString(err.Error())
	}
	return C.CString("")
}

//export goStopVpn
func goStopVpn() *C.char {
	coreMu.Lock()
	mgr := coreMgr
	coreMu.Unlock()
	if mgr == nil {
		return C.CString("")
	}
	if _, err := mgr.Stop(); err != nil {
		return C.CString(err.Error())
	}
	return C.CString("")
}

//export goUpdateDefaultInterface
func goUpdateDefaultInterface(cIfName *C.char, ifIndex C.int, isExpensive C.int, isConstrained C.int) {
	ifName := C.GoString(cIfName)
	coreMu.Lock()
	plat := corePlat
	coreMu.Unlock()
	if plat != nil {
		plat.UpdateDefaultInterface(ifName, int(ifIndex), isExpensive != 0, isConstrained != 0)
	}
}

//export goIsRunning
func goIsRunning() C.int {
	coreMu.Lock()
	mgr := coreMgr
	coreMu.Unlock()
	if mgr == nil {
		return 0
	}
	st, _, _ := mgr.Status()
	if st.State == engine.StateConnected || st.State == engine.StateConnecting {
		return 1
	}
	return 0
}

//export goShutdown
func goShutdown() {
	coreMu.Lock()
	mgr := coreMgr
	cancel := coreCancel
	coreMgr = nil
	corePlat = nil
	coreCancel = nil
	coreUIURL = ""
	coreMu.Unlock()

	if mgr != nil {
		_, _ = mgr.Stop()
		mgr.Close()
	}
	if cancel != nil {
		cancel()
	}
}

func main() {}
