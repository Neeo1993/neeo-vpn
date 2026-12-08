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
	kernel32Mod                        = syscall.NewLazyDLL("kernel32.dll")
	advapi32Mod                        = syscall.NewLazyDLL("advapi32.dll")
	wtsapi32Mod                        = syscall.NewLazyDLL("wtsapi32.dll")
	userenvMod                         = syscall.NewLazyDLL("userenv.dll")
	procWTSGetActiveConsoleSessionId   = kernel32Mod.NewProc("WTSGetActiveConsoleSessionId")
	procProcessIdToSessionId           = kernel32Mod.NewProc("ProcessIdToSessionId")
	procCreateProcessAsUserW           = advapi32Mod.NewProc("CreateProcessAsUserW")
	procWTSQueryUserToken              = wtsapi32Mod.NewProc("WTSQueryUserToken")
	procCreateEnvironmentBlock         = userenvMod.NewProc("CreateEnvironmentBlock")
	procDestroyEnvironmentBlock        = userenvMod.NewProc("DestroyEnvironmentBlock")
)

// LaunchInActiveUserSession starts exePath in the interactive desktop user session.
// If the current process is running in Session 0 (launched from NeeoVPNService under SYSTEM during self-update),
// it uses the official WTSQueryUserToken + CreateProcessAsUserW API so the UI appears on the user's desktop
// with normal (non-admin) privileges.
func LaunchInActiveUserSession(exePath, workDir string) error {
	var mySession uint32
	_, _, _ = procProcessIdToSessionId.Call(uintptr(windows.GetCurrentProcessId()), uintptr(unsafe.Pointer(&mySession)))
	if mySession != 0 {
		cmd := exec.Command(exePath)
		cmd.Dir = workDir
		return cmd.Start()
	}

	activeSession, _, _ := procWTSGetActiveConsoleSessionId.Call()
	if uint32(activeSession) == 0xFFFFFFFF {
		return fmt.Errorf("no active user session")
	}

	var userToken windows.Token
	r1, _, err := procWTSQueryUserToken.Call(activeSession, uintptr(unsafe.Pointer(&userToken)))
	if r1 == 0 {
		return fmt.Errorf("WTSQueryUserToken: %w", err)
	}
	defer userToken.Close()

	var primaryToken windows.Token
	if err := windows.DuplicateTokenEx(
		userToken,
		windows.MAXIMUM_ALLOWED,
		nil,
		windows.SecurityIdentification,
		windows.TokenPrimary,
		&primaryToken,
	); err != nil {
		return fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer primaryToken.Close()

	var envBlock uintptr
	r1, _, _ = procCreateEnvironmentBlock.Call(uintptr(unsafe.Pointer(&envBlock)), uintptr(primaryToken), 0)
	if r1 != 0 && envBlock != 0 {
		defer procDestroyEnvironmentBlock.Call(envBlock)
	}

	appUTF16, _ := syscall.UTF16PtrFromString(exePath)
	cmdUTF16, _ := syscall.UTF16PtrFromString(fmt.Sprintf(`"%s"`, exePath))
	dirUTF16, _ := syscall.UTF16PtrFromString(workDir)
	desktopUTF16, _ := syscall.UTF16PtrFromString(`winsta0\default`)

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Desktop = desktopUTF16

	var pi windows.ProcessInformation
	flags := uint32(windows.CREATE_UNICODE_ENVIRONMENT)
	r1, _, callErr := procCreateProcessAsUserW.Call(
		uintptr(primaryToken),
		uintptr(unsafe.Pointer(appUTF16)),
		uintptr(unsafe.Pointer(cmdUTF16)),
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
		return fmt.Errorf("CreateProcessAsUserW: %w", callErr)
	}
	_ = windows.CloseHandle(pi.Thread)
	_ = windows.CloseHandle(pi.Process)
	return nil
}
