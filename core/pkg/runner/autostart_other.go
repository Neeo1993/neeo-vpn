//go:build !windows

package runner

// ApplyAutoStart is a no-op on non-Windows hosts during cross-platform development/testing.
func ApplyAutoStart(enabled bool) error {
	return nil
}
