//go:build windows

package winutil

import (
	"errors"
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

	return stopAndWait(s)
}

func stopAndWait(s *mgr.Service) (bool, error) {
	requested := false
	deadline := time.Now().Add(8 * time.Second)
	for {
		st, err := s.Query()
		if err != nil {
			return false, fmt.Errorf("запрос состояния службы %s: %w", ServiceName, err)
		}
		if st.State == svc.Stopped {
			return requested, nil
		}
		if time.Now().After(deadline) {
			return false, fmt.Errorf("таймаут остановки службы %s (последнее состояние: %d)", ServiceName, st.State)
		}
		if !requested && st.State != svc.StopPending && st.State != svc.StartPending {
			if _, err := s.Control(svc.Stop); err != nil {
				if !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
					return false, fmt.Errorf("остановка службы %s: %w", ServiceName, err)
				}
			} else {
				requested = true
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// RestartExistingService runs only after restoring the old files and configuration.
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
	return waitRunning(s)
}

// ErrServiceRollback prevents starting a service whose previous SCM state could not be restored.
var ErrServiceRollback = errors.New("не удалось восстановить состояние службы")

// InstallAndStartService creates or updates NeeoVPNService via native Win32 SCM APIs
// (no sc.exe / schtasks.exe) and waits until it reaches Running state.
func InstallAndStartService(exePath, dataDir string) (result error) {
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
	created := errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST)
	if created {
		s, err = m.CreateService(ServiceName, exePath, cfg, "--service", "--data-dir", dataDir)
		if err != nil {
			return fmt.Errorf("создание службы %s: %w", ServiceName, err)
		}
	} else if err != nil {
		return fmt.Errorf("доступ к службе: %w", err)
	}
	defer s.Close()
	var original mgr.Config
	if !created {
		if _, err := stopAndWait(s); err != nil {
			return err
		}
		original, err = s.Config()
		if err != nil {
			return fmt.Errorf("чтение конфигурации службы: %w", err)
		}
	}
	// UpdateConfig itself is multi-step. Restore the original SCM entry even
	// when the update fails part way through, before setup restores the files.
	defer func() {
		if result == nil {
			return
		}
		if _, e := stopAndWait(s); e != nil {
			// If the new service hung in StartPending, terminate it so file rollback can proceed.
			TerminateProcessesByPath(exePath)
			if _, e2 := stopAndWait(s); e2 != nil {
				result = errors.Join(result, ErrServiceRollback, e, e2)
			}
		}
		var e error
		if created {
			e = s.Delete()
		} else {
			e = s.UpdateConfig(original)
		}
		if e != nil {
			result = errors.Join(result, ErrServiceRollback, fmt.Errorf("откат конфигурации службы: %w", e))
		}
	}()
	if !created {
		cfg = original
		if cfg.ServiceType == 0 {
			cfg.ServiceType = windows.SERVICE_WIN32_OWN_PROCESS
		}
		cfg.DisplayName = ServiceDisplayName
		cfg.Description = ServiceDescription
		cfg.StartType = mgr.StartAutomatic
		cfg.BinaryPathName = fmt.Sprintf(`"%s" --service --data-dir "%s"`, exePath, dataDir)
		if err := s.UpdateConfig(cfg); err != nil {
			return fmt.Errorf("обновление конфигурации службы: %w", err)
		}
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("запуск службы %s: %w", ServiceName, err)
	}

	if err := waitRunning(s); err != nil {
		return err
	}
	// Configure automatic recovery (restart after 3s on unexpected crash)
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 3 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
	}, 86400)

	return nil
}

func waitRunning(s *mgr.Service) error {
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
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil // already removed
		}
		return fmt.Errorf("доступ к службе %s: %w", ServiceName, err)
	}
	defer s.Close()

	if _, err := stopAndWait(s); err != nil {
		return err
	}
	if err := s.Delete(); err != nil {
		return fmt.Errorf("удаление службы %s: %w", ServiceName, err)
	}
	return nil
}
