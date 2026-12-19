package antidpi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type native string

// probeHash is supplied by the Windows build from the exact helper it ships.
var probeHash string

var runtimeFiles = map[string]string{
	"neeo-flow.lua":      "dc15faa1972869e751d1a80501161808b2119080947977e5ab43d03b3c43c0e2",
	"cygwin1.dll":        "103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b",
	"WinDivert.dll":      "16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0",
	"WinDivert64.sys":    "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
	"winws2.exe":         "9f03a077ddf22cc5704176bd5c2bcbf54246f83bf3f04d001301f91e2408ed2d",
	"zapret-antidpi.lua": "89f7185d50f9313fd0678ee71edfee96b1d5a88925226067824ee0396f2d9bee",
	"zapret-lib.lua":     "e5a0e83ca363f8df8ff8e7460fa1dc5e3b4a930932be1048593a9465fffbd944",
}

func (n native) verify(name, digest string) bool {
	path := filepath.Join(string(n), name)
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() > 32<<20 {
		return false
	}
	f, e := os.Open(path)
	if e != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	nBytes, e := io.Copy(h, io.LimitReader(f, st.Size()+1))
	return e == nil && nBytes == st.Size() && fmt.Sprintf("%x", h.Sum(nil)) == digest
}

// InspectRuntime checks the installed files locally. The report never
// includes installation paths or a list of unrelated processes.
func InspectRuntime(dir, helperHash string) []string {
	n := native(dir)
	missing := []string{}
	for name, digest := range runtimeFiles {
		if !n.verify(name, digest) {
			missing = append(missing, name)
		}
	}
	for i := range Strategies() {
		if !n.verify(probeName(i), helperHash) {
			missing = append(missing, probeName(i))
		}
	}
	return missing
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
	start := time.Now()
	failed := func(reason string) Probe { return Probe{Failure: reason, MS: max(1, time.Since(start).Milliseconds())} }
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if !n.verify(probeName(i), probeHash) {
		return failed("helper")
	}
	var args []string
	if quic {
		args = []string{"--http3"}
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
