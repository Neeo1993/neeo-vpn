//go:build windows

package winutil

import (
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const (
	uninstallSubKey = `Software\Microsoft\Windows\CurrentVersion\Uninstall\NeeoVPN`
	runSubKey       = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValueName    = "NeeoVPN"
)

// ReadExistingInstallDir returns the previous InstallLocation from Windows Uninstall registry if present.
func ReadExistingInstallDir() string {
	for _, root := range []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER} {
		k, err := registry.OpenKey(root, uninstallSubKey, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		loc, _, err := k.GetStringValue("InstallLocation")
		_ = k.Close()
		if err == nil && strings.TrimSpace(loc) != "" {
			return strings.TrimSpace(loc)
		}
	}
	return ""
}

// RegisterUninstall registers Neeo VPN in Windows Apps & Features via native Win32 Registry API (zero reg.exe).
func RegisterUninstall(appVersion, publisher, projectURL, targetDir string, totalBytes int64) error {
	// Remove legacy HKCU entry so the app never appears duplicated in Apps & Features.
	_ = registry.DeleteKey(registry.CURRENT_USER, uninstallSubKey)

	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstallSubKey, registry.SET_VALUE)
	if err != nil {
		// Fallback to HKCU if HKLM is somehow unavailable
		k, _, err = registry.CreateKey(registry.CURRENT_USER, uninstallSubKey, registry.SET_VALUE)
		if err != nil {
			return err
		}
	}
	defer k.Close()

	uninstallExe := filepath.Join(targetDir, "uninstall.exe")
	iconPath := filepath.Join(targetDir, "neeo-vpn.ico")
	sizeKB := uint32(totalBytes / 1024)
	if sizeKB < 1024 {
		sizeKB = 60000
	}

	_ = k.SetStringValue("DisplayName", "Neeo VPN")
	_ = k.SetStringValue("DisplayVersion", appVersion)
	_ = k.SetStringValue("Publisher", publisher)
	_ = k.SetStringValue("DisplayIcon", iconPath)
	_ = k.SetStringValue("InstallLocation", targetDir)
	_ = k.SetStringValue("UninstallString", fmt.Sprintf(`"%s"`, uninstallExe))
	_ = k.SetStringValue("QuietUninstallString", fmt.Sprintf(`"%s" --silent`, uninstallExe))
	_ = k.SetStringValue("URLInfoAbout", projectURL)
	_ = k.SetDWordValue("EstimatedSize", sizeKB)
	_ = k.SetDWordValue("NoModify", 1)
	_ = k.SetDWordValue("NoRepair", 1)
	return nil
}

// UnregisterUninstall deletes both HKLM and HKCU uninstall entries via Win32 Registry API.
func UnregisterUninstall() {
	_ = registry.DeleteKey(registry.LOCAL_MACHINE, uninstallSubKey)
	_ = registry.DeleteKey(registry.CURRENT_USER, uninstallSubKey)
}

// SetAutoStart registers or removes the unprivileged UI client from HKCU\...\Run via Win32 Registry API.
func SetAutoStart(exePath string, enabled bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runSubKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	if !enabled {
		err := k.DeleteValue(runValueName)
		if err != nil && err != registry.ErrNotExist {
			return err
		}
		return nil
	}
	return k.SetStringValue(runValueName, fmt.Sprintf(`"%s" --minimized`, exePath))
}
