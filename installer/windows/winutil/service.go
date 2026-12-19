//go:build windows

package winutil

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	ServiceName        = "NeeoVPNService"
	ServiceDisplayName = "Neeo VPN Service"
	ServiceDescription = "Фоновая служба туннеля и маршрутизации Neeo VPN (sing-box + Xray-core)"
)

// StopService stops NeeoVPNService if installed and running, waiting up to 8 seconds.
// It reports whether setup stopped a running service.
func StopService() (bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		if err == windows.ERROR_SERVICE_DOES_NOT_EXIST {
			return false, nil
		}
		return false, fmt.Errorf("доступ к службе: %w", err)
	}
	defer s.Close()

	st, err := s.Query()
	if err != nil {
		return false, fmt.Errorf("запрос состояния службы %s: %w", ServiceName, err)
	}
	if st.State == svc.Stopped {
		return false, nil
	}
	if _, err := s.Control(svc.Stop); err != nil {
		return false, fmt.Errorf("остановка службы %s: %w", ServiceName, err)
	}
	lastState := st.State
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil {
			return false, fmt.Errorf("ожидание остановки службы %s: %w", ServiceName, err)
		}
		lastState = st.State
		if st.State == svc.Stopped {
			return true, nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return false, fmt.Errorf("таймаут остановки службы %s (последнее состояние: %d)", ServiceName, lastState)
}

// RestartExistingService is only used before any installed file has
// changed. Keep the existing command line, account and service options.
func RestartExistingService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.Start(); err != nil && err != windows.ERROR_SERVICE_ALREADY_RUNNING {
		return fmt.Errorf("%s: %w", ServiceName, err)
	}
	return nil
}

// InstallAndStartService creates or updates NeeoVPNService via native Win32 SCM APIs
// (no sc.exe / schtasks.exe) and waits until it reaches Running state.
func InstallAndStartService(exePath, dataDir string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("подключение к диспетчеру служб Windows: %w", err)
	}
	defer m.Disconnect()

	cfg := mgr.Config{
		ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
		ErrorControl: mgr.ErrorNormal,
		DisplayName:  ServiceDisplayName,
		Description:  ServiceDescription,
		StartType:    mgr.StartAutomatic,
	}

	s, err := m.OpenService(ServiceName)
	if err != nil {
		s, err = m.CreateService(ServiceName, exePath, cfg, "--service", "--data-dir", dataDir)
		if err != nil {
			return fmt.Errorf("создание службы %s: %w", ServiceName, err)
		}
	} else {
		// Ensure stopped before updating binary path
		if st, qErr := s.Query(); qErr == nil && st.State != svc.Stopped {
			_, _ = s.Control(svc.Stop)
			stopped := false
			lastState := st.State
			deadline := time.Now().Add(8 * time.Second)
			for time.Now().Before(deadline) {
				if st, qErr := s.Query(); qErr == nil {
					lastState = st.State
					if st.State == svc.Stopped {
						stopped = true
						break
					}
				}
				time.Sleep(200 * time.Millisecond)
			}
			if !stopped {
				s.Close()
				return fmt.Errorf("не удалось остановить существующую службу %s перед обновлением (состояние: %d)", ServiceName, lastState)
			}
		}
		if curCfg, cErr := s.Config(); cErr == nil {
			cfg = curCfg
		}
		if cfg.ServiceType == 0 {
			cfg.ServiceType = windows.SERVICE_WIN32_OWN_PROCESS
		}
		cfg.DisplayName = ServiceDisplayName
		cfg.Description = ServiceDescription
		cfg.StartType = mgr.StartAutomatic
		cfg.BinaryPathName = fmt.Sprintf(`"%s" --service --data-dir "%s"`, exePath, dataDir)
		if err := s.UpdateConfig(cfg); err != nil {
			s.Close()
			return fmt.Errorf("обновление конфигурации службы: %w", err)
		}
	}
	defer s.Close()

	// Configure automatic recovery (restart after 3s on unexpected crash)
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 3 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
	}, 86400)

	if err := s.Start(); err != nil {
		return fmt.Errorf("запуск службы %s: %w", ServiceName, err)
	}

	var lastState svc.State
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err == nil {
			lastState = st.State
			if st.State == svc.Running {
				return nil
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("служба %s не перешла в состояние Running за 10 с (состояние: %d)", ServiceName, lastState)
}

// UninstallService stops and deletes NeeoVPNService via Win32 SCM APIs.
func UninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return nil // already removed
	}
	defer s.Close()

	if st, qErr := s.Query(); qErr == nil && st.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			if st, qErr := s.Query(); qErr != nil || st.State == svc.Stopped {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	if err := s.Delete(); err != nil {
		return fmt.Errorf("удаление службы %s: %w", ServiceName, err)
	}
	return nil
}
