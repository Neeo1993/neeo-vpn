//go:build windows

package runner

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

const (
	autoStartTaskName = "NeeoVPNAutoStart"
	autoStartRegKey   = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
	autoStartRegValue = "NeeoVPN"
)

// ApplyAutoStart registers or removes Windows login autostart for Neeo VPN.
// Uses Task Scheduler (/RL HIGHEST) so the elevated TUN client starts silently into the tray without a UAC prompt,
// falling back to HKCU\...\Run if task creation is unavailable.
func ApplyAutoStart(enabled bool) error {
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}

	if !enabled {
		// Remove both Task Scheduler entry and HKCU Run fallback (ignore missing entries)
		_ = runHiddenCmd("schtasks.exe", "/Delete", "/TN", autoStartTaskName, "/F")
		_ = runHiddenCmd("reg.exe", "delete", autoStartRegKey, "/v", autoStartRegValue, "/f")
		return nil
	}

	taskCmd := fmt.Sprintf(`"%s" --minimized`, exePath)
	if err := runHiddenCmd("schtasks.exe", "/Create", "/TN", autoStartTaskName, "/TR", taskCmd, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F"); err == nil {
		// Clean up any older Run registry entry so Windows does not launch twice
		_ = runHiddenCmd("reg.exe", "delete", autoStartRegKey, "/v", autoStartRegValue, "/f")
		return nil
	}

	// Fallback 1: standard scheduled task without /RL HIGHEST
	if err := runHiddenCmd("schtasks.exe", "/Create", "/TN", autoStartTaskName, "/TR", taskCmd, "/SC", "ONLOGON", "/F"); err == nil {
		_ = runHiddenCmd("reg.exe", "delete", autoStartRegKey, "/v", autoStartRegValue, "/f")
		return nil
	}

	// Fallback 2: HKCU Run registry key
	if err := runHiddenCmd("reg.exe", "add", autoStartRegKey, "/v", autoStartRegValue, "/t", "REG_SZ", "/d", taskCmd, "/f"); err != nil {
		return fmt.Errorf("не удалось включить автозапуск Windows: %w", err)
	}
	return nil
}

func runHiddenCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%v: %s", err, msg)
		}
		return err
	}
	return nil
}
