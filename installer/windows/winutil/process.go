//go:build windows

package winutil

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32ProcDLL               = windows.NewLazySystemDLL("kernel32.dll")
	procQueryFullProcessImageName = kernel32ProcDLL.NewProc("QueryFullProcessImageNameW")
)

// TerminateProcessesByPath cleanly terminates running processes whose full executable image path
// matches expectedExePath (case-insensitive) using native Win32 Toolhelp32 + QueryFullProcessImageNameW.
func TerminateProcessesByPath(expectedExePath string) {
	cleanExpected := filepath.Clean(strings.TrimSpace(expectedExePath))
	if cleanExpected == "" {
		return
	}
	exeName := filepath.Base(cleanExpected)

	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snap)

	selfPID := uint32(os.Getpid())
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return
	}
	for {
		name := syscall.UTF16ToString(pe.ExeFile[:])
		if pe.ProcessID != selfPID && strings.EqualFold(name, exeName) {
			if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pe.ProcessID); err == nil {
				var buf [windows.MAX_PATH * 4]uint16
				size := uint32(len(buf))
				r1, _, _ := procQueryFullProcessImageName.Call(
					uintptr(h),
					0,
					uintptr(unsafe.Pointer(&buf[0])),
					uintptr(unsafe.Pointer(&size)),
				)
				if r1 != 0 && size > 0 {
					actualPath := filepath.Clean(syscall.UTF16ToString(buf[:size]))
					if strings.EqualFold(actualPath, cleanExpected) {
						_ = windows.TerminateProcess(h, 0)
						_, _ = windows.WaitForSingleObject(h, 3000)
					}
				}
				_ = windows.CloseHandle(h)
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
}

func WinDivertLocked(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_USER_MAPPED_FILE)
}

// ScheduleDeleteOnReboot marks path for deletion on next Windows restart via Win32 MoveFileExW (zero cmd.exe).
func ScheduleDeleteOnReboot(path string) error {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}
