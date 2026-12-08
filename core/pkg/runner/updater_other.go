//go:build !windows

package runner

import "errors"

func launchSelfUpdateInstaller(installerPath, installDir string) error {
	return errors.New("автоматическое применение обновления поддерживается только в Windows-версии")
}
