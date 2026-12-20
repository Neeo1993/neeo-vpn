package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
)

func testSetup(t *testing.T) (setupAssets, setupActions) {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := z.Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	pack, err := readAntiDPI(testAntiDPIZip(t, driverName, libraryName, "neeo-flow.lua", "neeo-probe-0.exe"))
	if err != nil {
		t.Fatal(err)
	}
	a := setupAssets{pack: pack, plain: []antiDPIFile{{"neeo-vpn.ico", []byte("new")}, {"README.txt", []byte("new")}}}
	for _, name := range []string{"neeo-vpn.exe", "wintun.dll", "libcronet.dll", "uninstall.exe"} {
		a.gzip = append(a.gzip, antiDPIFile{name, b.Bytes()})
	}
	return a, setupActions{
		driver: driverUpdate{active: func() bool { return false }, replace: antiDPIFile.install, locked: func(error) bool { return false },
			schedule: func(string, string) error { t.Fatal("unexpected scheduling"); return nil }},
		stop: func() (bool, error) { return true, nil }, closeClient: func() {},
		start: func() error { return nil }, restart: func() error { t.Fatal("unexpected restart"); return nil },
	}
}

func checkFile(t *testing.T, dir, name, want string) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || string(got) != want {
		t.Fatalf("%s: got %q, want %q (%v)", name, got, want, err)
	}
}

func testWorkDir(t *testing.T, dir string) string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, ".neeo-install-*"))
	if err != nil || len(paths) != 1 {
		t.Fatal(paths, err)
	}
	return paths[0]
}

func TestInstallRollback(t *testing.T) {
	names := []string{"neeo-vpn.exe", "wintun.dll", "libcronet.dll", "uninstall.exe", "neeo-flow.lua", "neeo-probe-0.exe", "neeo-probe-57.exe", "neeo-vpn.ico", "README.txt"}
	for _, fail := range append(names, "start", "active driver", "stopped", "new install") {
		t.Run(fail, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				a, h := testSetup(t)
				previous := map[string]string{"data/user_config.json": `{"theme":"dark"}`, "data/antidpi.json": "saved", "unrelated.txt": "keep"}
				if fail != "new install" {
					for _, name := range append(names, driverName, libraryName) {
						previous[name] = "old-" + name
					}
				}
				if fail == "active driver" {
					previous[driverName+pendingSuffix] = "previous pending"
					h.driver.active = func() bool { return true }
					h.driver.schedule = func(src, dst string) error { return nil }
				}
				if err := os.Mkdir(filepath.Join(dir, "data"), 0700); err != nil {
					t.Fatal(err)
				}
				for name, value := range previous {
					if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
						t.Fatal(err)
					}
				}
				checkPrevious := func() {
					for name, value := range previous {
						checkFile(t, dir, name, value)
					}
					for _, name := range []string{"neeo-probe-42.exe", libraryName + pendingSuffix} {
						if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
							t.Fatal("leftover", name, err)
						}
					}
				}
				wantRestart := fail != "stopped" && fail != "new install"
				h.stop = func() (bool, error) { return wantRestart, nil }
				failStart := fail == "start" || fail == "active driver" || fail == "stopped" || fail == "new install"
				h.closeClient = func() {
					if !failStart {
						// Lose one staged file after successful preparation. Even the old
						// destination moved immediately before this rename must come back.
						if err := os.Remove(filepath.Join(testWorkDir(t, dir), "new", fail)); err != nil {
							t.Fatal(err)
						}
					}
				}
				starts, restarts := 0, 0
				h.start = func() error {
					starts++
					checkFile(t, dir, "neeo-vpn.exe", "new")
					checkFile(t, dir, "neeo-probe-57.exe", "payload-neeo-probe-0.exe")
					if fail == "active driver" && !rebootPending(dir) {
						t.Fatal("missing staged driver")
					}
					return updateConfig(filepath.Join(dir, "data", "user_config.json"), applyRFPresets, func() error { return errors.New("failed start") })
				}
				h.restart = func() error { restarts++; checkPrevious(); return nil }
				if _, err := a.install(dir, h); err == nil {
					t.Fatal("expected failure")
				}
				if (starts == 1) != failStart || (restarts == 1) != wantRestart {
					t.Fatal(starts, restarts)
				}
				checkPrevious()
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range entries {
					if e.Name() != "data" && previous[e.Name()] == "" {
						t.Fatal("unexpected entry", e.Name())
					}
				}
			})
		})
	}
}

func TestInstallPreflightAndCommit(t *testing.T) {
	for _, tc := range []string{"invalid archive", "stop failure", "success", "rollback blocked", "service rollback failed", "cleanup after start"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				a, h := testSetup(t)
				if err := os.WriteFile(filepath.Join(dir, "neeo-vpn.exe"), []byte("old"), 0600); err != nil {
					t.Fatal(err)
				}
				if tc == "invalid archive" {
					a.gzip[1].data = []byte("bad")
				}
				h.stop = func() (bool, error) {
					if tc == "invalid archive" {
						t.Fatal("service stopped before validation")
					}
					checkFile(t, filepath.Join(testWorkDir(t, dir), "new"), "neeo-probe-57.exe", "payload-neeo-probe-0.exe")
					if tc == "stop failure" {
						return false, errors.New("stop failure")
					}
					return true, nil
				}
				h.start = func() error {
					if tc == "rollback blocked" {
						path := filepath.Join(dir, "neeo-vpn.exe")
						if err := os.Remove(path); err != nil {
							t.Fatal(err)
						}
						if err := os.Mkdir(path, 0700); err != nil {
							t.Fatal(err)
						}
						return errors.New("start failure")
					}
					if tc == "service rollback failed" {
						return rollbackError{os.ErrPermission}
					}
					if tc == "cleanup after start" {
						return configCleanupError{os.ErrPermission}
					}
					return nil
				}
				_, err := a.install(dir, h)
				if (err == nil) != (tc == "success") {
					t.Fatal(tc, err)
				}
				switch tc {
				case "rollback blocked":
					work := testWorkDir(t, dir)
					if !strings.Contains(err.Error(), work) {
						t.Fatal("no recovery path", err)
					}
					checkFile(t, filepath.Join(work, "previous"), "neeo-vpn.exe", "old")
					return
				case "success", "cleanup after start":
					checkFile(t, dir, "neeo-vpn.exe", "new")
					checkFile(t, dir, "neeo-probe-57.exe", "payload-neeo-probe-0.exe")
				default:
					checkFile(t, dir, "neeo-vpn.exe", "old")
				}
				if paths, _ := filepath.Glob(filepath.Join(dir, ".neeo-install-*")); len(paths) > 0 {
					t.Fatal(paths)
				}
			})
		})
	}
}
