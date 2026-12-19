package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
	"github.com/tailscale/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

func init() { diagnose = runReport }

type machineReport struct {
	Time           time.Time       `json:"utc"`
	Build          uint32          `json:"windows_build"`
	Service        string          `json:"service"`
	Driver         string          `json:"windivert"`
	RebootRequired bool            `json:"reboot_required,omitempty"`
	BadFiles       []string        `json:"missing_or_modified"`
	API            string          `json:"local_api"`
	Test           *antidpi.Report `json:"test,omitempty"`
}

// Request query access only. Running the diagnostic never needs elevation.
func serviceState(name string) string {
	h, e := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if e != nil {
		return "unknown"
	}
	defer windows.CloseServiceHandle(h)
	p, e := windows.UTF16PtrFromString(name)
	if e != nil {
		return "unknown"
	}
	handle, e := windows.OpenService(h, p, windows.SERVICE_QUERY_STATUS)
	if e == windows.ERROR_SERVICE_DOES_NOT_EXIST {
		return "absent"
	}
	if e != nil {
		return "unknown"
	}
	s := mgr.Service{Handle: handle, Name: name}
	defer s.Close()
	st, e := s.Query()
	if e != nil {
		return "unknown"
	}
	switch st.State {
	case windows.SERVICE_RUNNING:
		return "running"
	case windows.SERVICE_STOPPED:
		return "stopped"
	default:
		return "changing"
	}
}

func queryService(r *machineReport) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		dial, stop := context.WithTimeout(ctx, 3*time.Second)
		defer stop()
		return winio.DialPipeContext(dial, `\\.\pipe\neeo-vpn-service`)
	}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://neeo-service/api/antidpi/diagnostics", nil)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		r.API = antidpi.FailureCategory(err)
		return
	}
	defer resp.Body.Close()
	r.API = fmt.Sprintf("http_%d", resp.StatusCode)
	if resp.StatusCode != 200 {
		return
	}
	var result antidpi.Report
	dec := json.NewDecoder(io.LimitReader(resp.Body, 2<<20))
	dec.DisallowUnknownFields()
	if dec.Decode(&result) != nil || result.Schema != 1 {
		r.API = "incompatible"
		return
	}
	r.Test = &result
}

func runReport() error {
	path, err := os.Executable()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	r := machineReport{
		Time:    time.Now().UTC().Truncate(time.Second),
		Build:   windows.RtlGetVersion().BuildNumber,
		Service: serviceState("NeeoVPNService"), Driver: serviceState("WinDivert"),
	}
	r.BadFiles, r.RebootRequired = antidpi.InspectRuntime(dir, fmt.Sprintf("%x", sha256.Sum256(b)))
	if r.RebootRequired {
		fmt.Println("WinDivert update pending. Restart Windows to use AntiDPI.")
	}
	for _, file := range []string{"neeo-vpn.exe", "wintun.dll", "libcronet.dll"} {
		if info, e := os.Stat(filepath.Join(dir, file)); e != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			r.BadFiles = append(r.BadFiles, file)
		}
	}
	fmt.Printf("Service: %s. WinDivert: %s. Missing or modified files: %d.\n", r.Service, r.Driver, len(r.BadFiles))
	queryService(&r)
	if r.Test != nil {
		fmt.Printf("Mode: %s. Outcome: %s.\n", r.Test.Mode, r.Test.Outcome)
		if r.Test.Mode == "antidpi" {
			fmt.Printf("Saved strategy / host results: %d. Active checks below use the first test host per service.\n", len(r.Test.Matrix))
			if r.Test.Testing {
				fmt.Println("A test was still running. Run diagnostics again when it finishes.")
			}
		}
		for _, c := range r.Test.Checks {
			fmt.Printf("Target %d / %s / variant %d: success=%t (%d ms) HTTP=%d %s %s\n", c.Target, c.Transport, c.Variant, c.OK, c.MS, c.HTTP, c.Stage, c.Failure)
		}
	} else {
		fmt.Printf("Service check: %s.\n", r.API)
	}
	f, err := os.CreateTemp(".", "Neeo-diagnostic-*.json")
	if err != nil {
		f, err = os.CreateTemp("", "Neeo-diagnostic-*.json")
	}
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	e := enc.Encode(r)
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	abs, _ := filepath.Abs(f.Name())
	fmt.Printf("Local report: %s\n", abs)
	return nil
}
