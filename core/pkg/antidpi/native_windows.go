package antidpi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// probeHash is supplied by the Windows build from the exact helper it ships.
var probeHash string

var runtimeFiles = map[string]string{
	"neeo-flow.lua":      "da87aa21ccc1969e08161cb75868a108414928d330afa6764ace39fd263c4a59",
	"cygwin1.dll":        "103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b",
	"WinDivert.dll":      "16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0",
	"WinDivert64.sys":    "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
	"winws2.exe":         "9f03a077ddf22cc5704176bd5c2bcbf54246f83bf3f04d001301f91e2408ed2d",
	"zapret-antidpi.lua": "89f7185d50f9313fd0678ee71edfee96b1d5a88925226067824ee0396f2d9bee",
	"zapret-lib.lua":     "e5a0e83ca363f8df8ff8e7460fa1dc5e3b4a930932be1048593a9465fffbd944",
}

func driverFileLocked(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION) ||
		errors.Is(err, windows.ERROR_USER_MAPPED_FILE)
}

func (n native) driverUpdate() string {
	return n.checkDriverUpdate(runtimeFiles, time.Now().Add(-windows.DurationSinceBoot()), true)
}

// InspectRuntime checks the installed files locally. The report never
// includes installation paths or a list of unrelated processes.
func InspectRuntime(dir, helperHash string) (missing []string, reboot bool) {
	n := native(dir)
	missing = []string{}
	status := n.checkDriverUpdate(runtimeFiles, time.Now().Add(-windows.DurationSinceBoot()), false)
	for name, digest := range runtimeFiles {
		if !n.verify(name, digest) {
			if status == "reboot" && (name == "WinDivert64.sys" || name == "WinDivert.dll") && n.verify(name+pendingSuffix, digest) {
				reboot = true
				continue
			}
			missing = append(missing, name)
		}
	}
	for i := range Strategies() {
		if !n.verify(probeName(i), helperHash) {
			missing = append(missing, probeName(i))
		}
	}
	return missing, reboot
}

func New(ctx context.Context, dir string) *Controller {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	return open(ctx, dir, native(filepath.Dir(exe)))
}
func (n native) network() string {
	size := uint32(16384)
	for size <= 1<<20 {
		b := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&b[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return ""
		}
		hash := sha256.New()
		found := false
		for a := first; a != nil; a = a.Next {
			// Only Ethernet, Wi-Fi, PPP and mobile broadband. Ignore the TUN.
			switch a.IfType {
			case 6, 71, 23, 243, 244:
			default:
				continue
			}
			if a.OperStatus != windows.IfOperStatusUp || a.FirstGatewayAddress == nil || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
				continue
			}
			found = true
			fmt.Fprintf(hash, "%d/%v/%v/", a.Luid, a.NetworkGuid, a.FirstGatewayAddress.Address.IP())
			if a.FirstUnicastAddress != nil {
				fmt.Fprint(hash, a.FirstUnicastAddress.Address.IP())
			}
		}
		if !found {
			return ""
		}
		return fmt.Sprintf("%x", hash.Sum(nil)[:12])
	}
	return ""
}

type child struct {
	job  windows.Handle
	done chan struct{}
}

func (p *child) Done() <-chan struct{} { return p.done }
func (p *child) Close()                { windows.CloseHandle(p.job); <-p.done }
func (n native) launch(args []string) (process, error) {
	for name, digest := range runtimeFiles {
		if !n.verify(name, digest) {
			return nil, os.ErrInvalid
		}
	}
	if !n.verify(probeName(0), probeHash) {
		return nil, os.ErrInvalid
	}
	args, cleanup, err := compactHostlists(string(n), args)
	if err != nil {
		return nil, err
	}
	started := false
	defer func() {
		if !started {
			cleanup()
		}
	}()
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	cmd := exec.Command(filepath.Join(string(n), "winws2.exe"), args...)
	cmd.Dir = string(n)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if err = cmd.Start(); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, h)
		windows.CloseHandle(h)
	}
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		windows.CloseHandle(job)
		return nil, err
	}
	p := &child{job, make(chan struct{})}
	started = true
	go func() { cmd.Wait(); cleanup(); close(p.done) }()
	select {
	case <-p.done:
		p.Close()
		return nil, os.ErrProcessDone
	case <-time.After(750 * time.Millisecond):
		return p, nil
	}
}

func (n native) probe(ctx context.Context, i int, h string, quic bool) Probe {
	var args []string
	if quic {
		args = []string{"--http3"}
	}
	return n.runProbe(ctx, i, h, 6*time.Second, args...)
}

func (n native) video(ctx context.Context, i int) Probe {
	return n.runProbe(ctx, i, "", 9*time.Second, "--youtube-media")
}

func (n native) runProbe(ctx context.Context, i int, h string, timeout time.Duration, args ...string) Probe {
	start := time.Now()
	failed := func(reason string) Probe { return Probe{Failure: reason, MS: max(1, time.Since(start).Milliseconds())} }
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if !n.verify(probeName(i), probeHash) {
		return failed("helper")
	}
	cmd := exec.CommandContext(ctx, filepath.Join(string(n), probeName(i)), args...)
	cmd.Dir = string(n)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.Stdin = strings.NewReader(h)
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return failed(FailureCategory(ctx.Err()))
		}
		return failed("helper")
	}
	var v Probe
	if json.Unmarshal(out, &v) != nil || v.MS <= 0 || (!v.OK && v.Failure == "") {
		return failed("helper")
	}
	return v
}
