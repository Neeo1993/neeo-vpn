//go:build windows

package runner

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/release"
	"golang.org/x/sys/windows"
)

// Create the staging directory with a protected DACL before writing any file.
func windowsUpdateDir() (string, error) {
	dir := filepath.Join(os.TempDir(), "neeo-"+GenerateSessionToken())
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)")
	if err != nil {
		return "", err
	}
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err = windows.CreateDirectory(name, &sa); err != nil {
		return "", err
	}
	return dir, nil
}

// Recheck the file under a share-read-only handle held through process creation.
func launchVerified(path, installDir string, file release.File) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(handle), path)
	defer f.Close()
	if _, err = file.Inspect(f, io.Discard); err != nil {
		return err
	}
	return launchSelfUpdateInstaller(path, installDir)
}

func launchSelfUpdateInstaller(installerPath, installDir string) error {
	// If we can already write to installDir (standard when elevated or %LOCALAPPDATA%),
	// launch directly so child inherits existing admin privileges with zero extra UAC prompt.
	if f, err := os.CreateTemp(installDir, ".neeo-update-probe-*"); err == nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		cmd := exec.Command(installerPath, "--update-dir", installDir)
		cmd.Dir = filepath.Dir(installerPath)
		return cmd.Start()
	}

	// Otherwise request elevation via ShellExecuteW("runas")
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(installerPath)
	params, _ := syscall.UTF16PtrFromString("--update-dir " + syscall.EscapeArg(installDir))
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
