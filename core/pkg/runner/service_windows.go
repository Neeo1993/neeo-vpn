//go:build windows

package runner

import (
	"context"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/tailscale/go-winio"
	"golang.org/x/sys/windows/svc"
)

const (
	// WindowsServiceName is the SCM service name registered by the Windows installer.
	WindowsServiceName = "NeeoVPNService"
	// WindowsPipeName is the protected local Named Pipe used between the UI and Windows Service.
	WindowsPipeName = `\\.\pipe\neeo-vpn-service`
	// PipeSecurityDescriptor grants access only to SYSTEM (SY), Builtin Administrators (BA),
	// and Interactive Users (IU) — blocking remote/network and sandboxed browser access.
	PipeSecurityDescriptor = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)"
)

// IsRunningAsWindowsService reports whether the current process was started by Windows SCM.
func IsRunningAsWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// DialServicePipe opens a connection to the running NeeoVPNService Named Pipe.
func DialServicePipe(ctx context.Context) (net.Conn, error) {
	return winio.DialPipeContext(ctx, WindowsPipeName)
}

// WaitForServicePipe probes the service Named Pipe until it responds or timeout expires.
func WaitForServicePipe(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		c, err := DialServicePipe(ctx)
		cancel()
		if err == nil {
			_ = c.Close()
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

type neeoWinService struct {
	dataDir string
}

func (s *neeoWinService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	mgr, err := NewManager(s.dataDir, nil)
	if err != nil {
		log.Printf("[neeo-service] init manager failed: %v", err)
		return false, 1
	}
	defer mgr.Close()

	ln, err := winio.ListenPipe(WindowsPipeName, &winio.PipeConfig{
		SecurityDescriptor: PipeSecurityDescriptor,
		InputBufferSize:    65536,
		OutputBufferSize:   65536,
	})
	if err != nil {
		log.Printf("[neeo-service] listen pipe %s failed: %v", WindowsPipeName, err)
		return false, 2
	}

	srvCtx, cancelSrv := context.WithCancel(context.Background())
	defer cancelSrv()

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = ServeOnListener(srvCtx, mgr, ln)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: accepted}

	for req := range r {
		switch req.Cmd {
		case svc.Interrogate:
			changes <- req.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			_, _ = mgr.Stop()
			mgr.Close()
			cancelSrv()
			_ = ln.Close()
			select {
			case <-srvDone:
			case <-time.After(3 * time.Second):
			}
			return false, 0
		}
	}
	return false, 0
}

// RunWindowsService executes the Neeo VPN core under the Windows Service Control Manager.
func RunWindowsService(dataDir string) error {
	if IsRunningAsWindowsService() {
		return svc.Run(WindowsServiceName, &neeoWinService{dataDir: dataDir})
	}
	// Debug / foreground --service mode (e.g. manual console run with admin rights)
	mgr, err := NewManager(dataDir, nil)
	if err != nil {
		return err
	}
	defer mgr.Close()

	ln, err := winio.ListenPipe(WindowsPipeName, &winio.PipeConfig{
		SecurityDescriptor: PipeSecurityDescriptor,
		InputBufferSize:    65536,
		OutputBufferSize:   65536,
	})
	if err != nil {
		return fmt.Errorf("listen service pipe: %w", err)
	}
	defer ln.Close()

	log.Printf("[neeo-service] serving Named Pipe %s (dataDir=%s)", WindowsPipeName, dataDir)
	return ServeOnListener(context.Background(), mgr, ln)
}
