//go:build !windows

package runner

import "context"

// LaunchDesktopWindow falls back to ServeWebUI on non-Windows hosts during development.
func LaunchDesktopWindow(ctx context.Context, mgr *Manager, startMinimized bool) error {
	return ServeWebUI(ctx, mgr, "127.0.0.1:19870", !startMinimized)
}
