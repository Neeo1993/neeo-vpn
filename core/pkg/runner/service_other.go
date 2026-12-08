//go:build !windows

package runner

import (
	"errors"
	"time"
)

// IsRunningAsWindowsService always returns false on non-Windows platforms.
func IsRunningAsWindowsService() bool { return false }

// WaitForServicePipe always returns false on non-Windows platforms.
func WaitForServicePipe(timeout time.Duration) bool { return false }

// RunWindowsService is only supported on Windows.
func RunWindowsService(dataDir string) error {
	return errors.New("Windows Service mode is only supported on Windows")
}
