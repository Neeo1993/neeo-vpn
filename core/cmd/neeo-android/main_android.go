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
	coreMu        sync.Mutex
	coreMgr       *runner.Manager
	corePlat      *androidPlatform
	coreCancel    context.CancelFunc
	coreUISession string
)

//export goStartCore
func goStartCore(cDataDir *C.char) *C.char {
	dataDir := C.GoString(cDataDir)

	coreMu.Lock()
	defer coreMu.Unlock()

	if coreMgr != nil && coreUISession != "" {
		return C.CString(coreUISession)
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
		RouteNetwork: func(fd int) string {
			value := C.android_diagnostic_network(C.int(fd))
			if value == nil {
				return ""
			}
			defer C.free(unsafe.Pointer(value))
			return C.GoString(value)
		},
		RouteProtect: func(fd int) bool { return C.android_protect_fd(C.int(fd)) != 0 },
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
		IsIgnoringBatteryOptimizations: func() bool {
			return C.android_is_ignoring_battery_optimizations() != 0
		},
		RequestIgnoreBatteryOptimization: func() {
			C.android_request_ignore_battery_optimizations()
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

	pushStatus := func(st engine.StatusSnapshot, cfg runner.UserConfig) {
		nodeName := strings.TrimSpace(st.ActiveNodeName)
		if nodeName == "" {
			nodeName = strings.TrimSpace(cfg.ActiveNodeName)
		}
		if nodeName == "" && !cfg.NodeSelectionRequired && cfg.ActiveNodeID == "" {
			if nodes := mgr.Nodes(); len(nodes) > 0 && nodes[0] != nil {
				nodeName = strings.TrimSpace(nodes[0].Name)
			}
		}
		routeLbl := runner.ActiveRouteLabel(st, cfg)
		if st.RoutingMode == "antidpi" {
			nodeName = ""
		}
		cSt := C.CString(string(st.State))
		cNd := C.CString(nodeName)
		cMd := C.CString(routeLbl)
		C.android_on_status_changed(cSt, cNd, cMd)
		C.free(unsafe.Pointer(cSt))
		C.free(unsafe.Pointer(cNd))
		C.free(unsafe.Pointer(cMd))
	}
	mgr.SetStatusCallback(pushStatus)

	// Immediately populate the persistent Android status notification widget with initial state.
	initSt, _, _ := mgr.Status()
	pushStatus(initSt, mgr.GetConfig())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		mgr.Close()
		return C.CString("ERROR:listen ui: " + err.Error())
	}

	apiToken := runner.GenerateSessionToken()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_ = runner.ServeOnListenerWithOptions(ctx, mgr, ln, runner.ServeOptions{
			AuthToken:    apiToken,
			ExpectedHost: ln.Addr().String(),
		})
	}()

	coreMgr = mgr
	corePlat = plat
	coreCancel = cancel
	coreUISession = fmt.Sprintf("http://%s|%s", ln.Addr().String(), apiToken)
	return C.CString(coreUISession)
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
func goUpdateDefaultInterface(cIfName *C.char, ifIndex C.int, isExpensive C.int, isConstrained C.int, link *C.char) {
	ifName := C.GoString(cIfName)
	coreMu.Lock()
	plat := corePlat
	mgr := coreMgr
	coreMu.Unlock()
	if mgr != nil {
		mgr.AndroidNetworkChanged(C.GoString(link))
	}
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
	coreUISession = ""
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
