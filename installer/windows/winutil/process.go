//go:build windows

package winutil

import (
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TerminateProcessesByName cleanly terminates all running processes matching exeName (case-insensitive)
// using native Win32 Toolhelp32 APIs (zero taskkill.exe calls).
func TerminateProcessesByName(exeName string) {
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
			if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pe.ProcessID); err == nil {
				_ = windows.TerminateProcess(h, 0)
				_, _ = windows.WaitForSingleObject(h, 3000)
				_ = windows.CloseHandle(h)
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
}

// ScheduleDeleteOnReboot marks path for deletion on next Windows restart via Win32 MoveFileExW (zero cmd.exe).
func ScheduleDeleteOnReboot(path string) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	_ = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}
