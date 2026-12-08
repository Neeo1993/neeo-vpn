//go:build windows

package winutil

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32Mod                      = syscall.NewLazyDLL("kernel32.dll")
	advapi32Mod                      = syscall.NewLazyDLL("advapi32.dll")
	wtsapi32Mod                      = syscall.NewLazyDLL("wtsapi32.dll")
	userenvMod                       = syscall.NewLazyDLL("userenv.dll")
	procWTSGetActiveConsoleSessionId = kernel32Mod.NewProc("WTSGetActiveConsoleSessionId")
	procProcessIdToSessionId         = kernel32Mod.NewProc("ProcessIdToSessionId")
	procCreateProcessAsUserW         = advapi32Mod.NewProc("CreateProcessAsUserW")
	procWTSQueryUserToken            = wtsapi32Mod.NewProc("WTSQueryUserToken")
	procWTSEnumerateSessionsW        = wtsapi32Mod.NewProc("WTSEnumerateSessionsW")
	procWTSFreeMemory                = wtsapi32Mod.NewProc("WTSFreeMemory")
	procCreateEnvironmentBlock       = userenvMod.NewProc("CreateEnvironmentBlock")
	procDestroyEnvironmentBlock      = userenvMod.NewProc("DestroyEnvironmentBlock")
)

type wtsSessionInfoW struct {
	SessionID      uint32
	WinStationName *uint16
	State          uint32
}

const (
	wtsActive    = 0
	wtsConnected = 1
)

// LaunchInActiveUserSession starts exePath in the active interactive desktop user session.
// When called from Session 0 (SYSTEM service self-update), it enumerates active user sessions
// (console or RDP), acquires the user token with SecurityImpersonation, prepares the user's
// environment block, and launches exePath visibly on winsta0\default without UAC.
func LaunchInActiveUserSession(exePath, workDir string) error {
	var mySession uint32
	_, _, _ = procProcessIdToSessionId.Call(uintptr(windows.GetCurrentProcessId()), uintptr(unsafe.Pointer(&mySession)))
	if mySession != 0 {
		cmd := exec.Command(exePath)
		cmd.Dir = workDir
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CreationFlags: windows.CREATE_NEW_PROCESS_GROUP,
		}
		return cmd.Start()
	}

	// Ensure required privileges are enabled in our SYSTEM service token before
	// calling WTSQueryUserToken and CreateProcessAsUserW.
	enablePrivilege("SeTcbPrivilege")
	enablePrivilege("SeAssignPrimaryTokenPrivilege")
	enablePrivilege("SeIncreaseQuotaPrivilege")

	sessions := collectActiveUserSessions()
	if len(sessions) == 0 {
		return fmt.Errorf("no active user session found")
	}

	var lastErr error
	for _, sid := range sessions {
		if err := launchInSession(sid, exePath, workDir); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	return lastErr
}

func collectActiveUserSessions() []uint32 {
	seen := map[uint32]bool{}
	var out []uint32
	add := func(sid uint32) {
		if sid == 0 || sid == 0xFFFFFFFF || seen[sid] {
			return
		}
		seen[sid] = true
		out = append(out, sid)
	}

	if active, _, _ := procWTSGetActiveConsoleSessionId.Call(); uint32(active) != 0xFFFFFFFF {
		add(uint32(active))
	}

	var pInfo uintptr
	var count uint32
	r1, _, _ := procWTSEnumerateSessionsW.Call(0, 0, 1, uintptr(unsafe.Pointer(&pInfo)), uintptr(unsafe.Pointer(&count)))
	if r1 != 0 && pInfo != 0 {
		defer procWTSFreeMemory.Call(pInfo)
		itemSize := unsafe.Sizeof(wtsSessionInfoW{})
		for i := uint32(0); i < count; i++ {
			info := (*wtsSessionInfoW)(unsafe.Pointer(pInfo + uintptr(i)*itemSize))
			if info.State == wtsActive {
				add(info.SessionID)
			}
		}
		for i := uint32(0); i < count; i++ {
			info := (*wtsSessionInfoW)(unsafe.Pointer(pInfo + uintptr(i)*itemSize))
			if info.State == wtsConnected {
				add(info.SessionID)
			}
		}
	}
	return out
}

func launchInSession(sessionID uint32, exePath, workDir string) error {
	var userToken windows.Token
	r1, _, err := procWTSQueryUserToken.Call(uintptr(sessionID), uintptr(unsafe.Pointer(&userToken)))
	if r1 == 0 {
		return fmt.Errorf("WTSQueryUserToken(session=%d): %w", sessionID, err)
	}
	defer userToken.Close()

	// CreateProcessAsUserW requires a primary token with SecurityImpersonation level.
	launchToken := userToken
	var primaryToken windows.Token
	if dErr := windows.DuplicateTokenEx(
		userToken,
		windows.MAXIMUM_ALLOWED,
		nil,
		windows.SecurityImpersonation,
		windows.TokenPrimary,
		&primaryToken,
	); dErr == nil {
		defer primaryToken.Close()
		launchToken = primaryToken
	}

	var envBlock uintptr
	flags := uint32(windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_DEFAULT_ERROR_MODE)
	r1, _, _ = procCreateEnvironmentBlock.Call(uintptr(unsafe.Pointer(&envBlock)), uintptr(launchToken), 0)
	if r1 != 0 && envBlock != 0 {
		defer procDestroyEnvironmentBlock.Call(envBlock)
		flags |= windows.CREATE_UNICODE_ENVIRONMENT
	}

	appUTF16, _ := syscall.UTF16PtrFromString(exePath)
	// CreateProcessAsUserW may mutate lpCommandLine in place, so pass a dedicated mutable []uint16 buffer.
	cmdSlice, _ := syscall.UTF16FromString(fmt.Sprintf(`"%s"`, exePath))
	dirUTF16, _ := syscall.UTF16PtrFromString(workDir)
	desktopUTF16, _ := syscall.UTF16PtrFromString(`winsta0\default`)

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Desktop = desktopUTF16
	si.Flags = windows.STARTF_USESHOWWINDOW
	si.ShowWindow = windows.SW_SHOWNORMAL

	var pi windows.ProcessInformation
	r1, _, callErr := procCreateProcessAsUserW.Call(
		uintptr(launchToken),
		uintptr(unsafe.Pointer(appUTF16)),
		uintptr(unsafe.Pointer(&cmdSlice[0])),
		0,
		0,
		0,
		uintptr(flags),
		envBlock,
		uintptr(unsafe.Pointer(dirUTF16)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if r1 == 0 {
		return fmt.Errorf("CreateProcessAsUserW(session=%d): %w", sessionID, callErr)
	}
	_ = windows.CloseHandle(pi.Thread)
	_ = windows.CloseHandle(pi.Process)
	return nil
}

func enablePrivilege(name string) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return
	}
	defer token.Close()

	var luid windows.LUID
	nameUTF16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return
	}
	if err := windows.LookupPrivilegeValue(nil, nameUTF16, &luid); err != nil {
		return
	}
	tp := windows.Tokenprivileges{
		PrivilegeCount: 1,
		Privileges: [1]windows.LUIDAndAttributes{
			{
				Luid:       luid,
				Attributes: windows.SE_PRIVILEGE_ENABLED,
			},
		},
	}
	_ = windows.AdjustTokenPrivileges(token, false, &tp, 0, nil, nil)
}
