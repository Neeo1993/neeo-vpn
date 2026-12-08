//go:build windows

package runner

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows/registry"
)

const (
	autoStartRunKey   = `Software\Microsoft\Windows\CurrentVersion\Run`
	autoStartRunValue = "NeeoVPN"
)

// ApplyAutoStart registers or removes Windows login autostart for the unprivileged UI client
// using the native Win32 Registry API (HKCU\...\Run) — zero schtasks.exe / reg.exe calls.
func ApplyAutoStart(enabled bool) error {
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}

	key, _, err := registry.CreateKey(registry.CURRENT_USER, autoStartRunKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("открыть ключ автозапуска: %w", err)
	}
	defer key.Close()

	if !enabled {
		err := key.DeleteValue(autoStartRunValue)
		if err != nil && err != registry.ErrNotExist {
			return fmt.Errorf("удалить автозапуск: %w", err)
		}
		return nil
	}

	cmdVal := fmt.Sprintf(`"%s" --minimized`, exePath)
	if err := key.SetStringValue(autoStartRunValue, cmdVal); err != nil {
		return fmt.Errorf("записать автозапуск Windows: %w", err)
	}
	return nil
}
