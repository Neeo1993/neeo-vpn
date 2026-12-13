//go:build !windows

package runner

import (
	"errors"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/release"
)

func windowsUpdateDir() (string, error) {
	return "", errors.New("установщик Windows недоступен")
}

func launchVerified(installerPath, installDir string, file release.File) error {
	return errors.New("автоматическое применение обновления поддерживается только в Windows-версии")
}
