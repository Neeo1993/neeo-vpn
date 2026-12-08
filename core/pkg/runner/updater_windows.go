//go:build windows

package runner

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"
)

func launchSelfUpdateInstaller(installerPath, installDir string) error {
	// If we can already write to installDir (standard when elevated or %LOCALAPPDATA%),
	// launch directly so child inherits existing admin privileges with zero extra UAC prompt.
	probe := filepath.Join(installDir, ".neeo-update-probe")
	if f, err := os.OpenFile(probe, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644); err == nil {
		_ = f.Close()
		_ = os.Remove(probe)
		cmd := exec.Command(installerPath, "--update-dir", installDir)
		cmd.Dir = filepath.Dir(installerPath)
		return cmd.Start()
	}

	// Otherwise request elevation via ShellExecuteW("runas")
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(installerPath)
	params, _ := syscall.UTF16PtrFromString(fmt.Sprintf(`--update-dir "%s"`, installDir))
	dir, _ := syscall.UTF16PtrFromString(filepath.Dir(installerPath))
	procShellExecuteW := shell32Win.NewProc("ShellExecuteW")
	ret, _, _ := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)),
		uintptr(unsafe.Pointer(dir)),
		1,
	)
	if ret <= 32 {
		return fmt.Errorf("не удалось запустить установщик обновления (код %d)", ret)
	}
	return nil
}
