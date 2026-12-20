package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func (u driverUpdate) install(dir string, pack antiDPIPackage) (int64, error) {
	tx, err := newTransaction(dir)
	if err != nil {
		return 0, err
	}
	defer tx.cleanup()
	n, err := u.apply(tx, pack)
	if err != nil {
		err = errors.Join(err, tx.rollback())
	}
	return n, err
}

func TestDriverUpdate(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		active, lockRename, queueFails bool
		oldDriver, oldDLL              string
		queued                         int
	}{
		{"fresh", true, false, false, "", "", 0},
		{"identical active", true, false, false, "driver", "library", 0},
		{"available", false, false, false, "old", "old", 0},
		{"active pair", true, false, false, "old", "old", 2},
		{"active sys only", true, false, false, "old", "library", 1},
		{"locked after query", false, true, false, "old", "old", 2},
		{"locked dll", false, true, false, "driver", "old", 1},
		{"second request fails", true, false, true, "old", "old", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			pack := antiDPIPackage{driver: antiDPIFile{driverName, []byte("driver")}, library: antiDPIFile{libraryName, []byte("library")}}
			old := map[string]string{driverName: tc.oldDriver, libraryName: tc.oldDLL}
			for name, data := range old {
				if data != "" {
					if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			queued := map[string]string{}
			queueErr := errors.New("queue unavailable")
			u := driverUpdate{
				active: func() bool { return tc.active },
				locked: func(err error) bool { return errors.Is(err, os.ErrPermission) },
				replace: func(a antiDPIFile, dir string) (int64, error) {
					if tc.lockRename {
						return 0, &os.LinkError{Op: "rename", New: filepath.Join(dir, a.name), Err: os.ErrPermission}
					}
					return a.install(dir)
				},
				schedule: func(src, dst string) error {
					if src != dst+pendingSuffix || filepath.Dir(dst) != dir || old[filepath.Base(dst)] == "" {
						t.Fatal(src, dst)
					}
					queued[src] = dst
					if tc.queueFails && len(queued) == 2 {
						return queueErr
					}
					return nil
				},
			}
			n, err := u.install(dir, pack)
			if len(queued) != tc.queued || (err != nil) != tc.queueFails || tc.queueFails && !errors.Is(err, queueErr) {
				t.Fatal(queued, err)
			}
			if err == nil && n != int64(len("driverlibrary")) {
				t.Fatal(n)
			}
			if rebootPending(dir) != (tc.queued > 0 && !tc.queueFails) {
				t.Fatal("wrong reboot state")
			}
			for src, dst := range queued {
				if b, e := os.ReadFile(dst); e != nil || string(b) != old[filepath.Base(dst)] {
					t.Fatal("changed live file", e)
				}
				if tc.queueFails {
					continue
				}
				if e := os.Rename(src, dst); e != nil {
					t.Fatal(e)
				}
			}
			if rebootPending(dir) {
				t.Fatal("pending file left behind")
			}
			if tc.queueFails {
				return
			}
			for _, a := range []antiDPIFile{pack.driver, pack.library} {
				if ok, e := a.matches(filepath.Join(dir, a.name)); !ok || e != nil {
					t.Fatal(a.name, e)
				}
			}
		})
	}
}

func TestPendingUpgradeSuperseded(t *testing.T) {
	dir := t.TempDir()
	u := driverUpdate{active: func() bool { return true }, replace: antiDPIFile.install,
		locked: func(error) bool { return false }, schedule: func(string, string) error { return nil }}
	for _, version := range []string{"original", "next", "newest", "original"} {
		p := antiDPIPackage{driver: antiDPIFile{driverName, []byte(version)}, library: antiDPIFile{libraryName, []byte("library")}}
		if _, err := u.install(dir, p); err != nil {
			t.Fatal(err)
		}
		if rebootPending(dir) != (version != "original") {
			t.Fatal(version)
		}
		if version != "original" {
			if ok, err := p.driver.matches(filepath.Join(dir, driverName+pendingSuffix)); err != nil || !ok {
				t.Fatal(version, err)
			}
		}
	}
}

func TestDriverUpdateRejectsOtherErrors(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, driverName), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	p := antiDPIPackage{driver: antiDPIFile{driverName, []byte("new")}, library: antiDPIFile{libraryName, []byte("library")}}
	u := driverUpdate{active: func() bool { return false }, locked: func(error) bool { return true },
		replace:  func(antiDPIFile, string) (int64, error) { return 0, &os.PathError{Op: "create", Err: os.ErrPermission} },
		schedule: func(string, string) error { t.Fatal("unrelated error scheduled"); return nil }}
	if _, err := u.install(dir, p); !errors.Is(err, os.ErrPermission) || rebootPending(dir) {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, driverName+pendingSuffix), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := u.install(dir, p); !errors.Is(err, os.ErrInvalid) {
		t.Fatal(err)
	}
}

func TestDriverRollbackAfterDLLFailure(t *testing.T) {
	for _, old := range []string{"old driver", ""} {
		dir := t.TempDir()
		path := filepath.Join(dir, driverName)
		if old != "" {
			if err := os.WriteFile(path, []byte(old), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, libraryName), []byte("old library"), 0600); err != nil {
			t.Fatal(err)
		}
		pack := antiDPIPackage{driver: antiDPIFile{driverName, []byte("new driver")}, library: antiDPIFile{libraryName, []byte("new library")}}
		queueErr := errors.New("queue unavailable")
		u := driverUpdate{
			active: func() bool { return false },
			locked: func(err error) bool { return errors.Is(err, os.ErrPermission) },
			replace: func(file antiDPIFile, dir string) (int64, error) {
				if file.name == libraryName {
					return 0, &os.LinkError{Op: "rename", New: filepath.Join(dir, file.name), Err: os.ErrPermission}
				}
				return file.install(dir)
			},
			schedule: func(src, dst string) error { return queueErr },
		}
		if _, err := u.install(dir, pack); !errors.Is(err, queueErr) || rebootPending(dir) {
			t.Fatal("expected queue failure with clean staging", err)
		}
		data, err := os.ReadFile(path)
		if old == "" && !os.IsNotExist(err) || old != "" && (err != nil || string(data) != old) {
			t.Fatal("partial driver update", string(data), err)
		}
	}
}

func TestDriverDefersBothWhenDLLLockedAfterSysReplaced(t *testing.T) {
	dir := t.TempDir()
	sysPath := filepath.Join(dir, driverName)
	dllPath := filepath.Join(dir, libraryName)
	if err := os.WriteFile(sysPath, []byte("old driver"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dllPath, []byte("old library"), 0600); err != nil {
		t.Fatal(err)
	}
	pack := antiDPIPackage{driver: antiDPIFile{driverName, []byte("new driver")}, library: antiDPIFile{libraryName, []byte("new library")}}
	queued := map[string]string{}
	u := driverUpdate{
		active: func() bool { return false },
		locked: func(err error) bool { return errors.Is(err, os.ErrPermission) },
		replace: func(file antiDPIFile, dir string) (int64, error) {
			if file.name == libraryName {
				return 0, &os.PathError{Op: "open", Path: filepath.Join(dir, file.name), Err: os.ErrPermission}
			}
			return file.install(dir)
		},
		schedule: func(src, dst string) error {
			queued[filepath.Base(src)] = filepath.Base(dst)
			return nil
		},
	}
	if _, err := u.install(dir, pack); err != nil {
		t.Fatal(err)
	}
	if len(queued) != 2 || queued[driverName+pendingSuffix] != driverName || queued[libraryName+pendingSuffix] != libraryName {
		t.Fatalf("expected both driver and dll deferred, got %v", queued)
	}
	if got, err := os.ReadFile(sysPath); err != nil || string(got) != "old driver" {
		t.Fatalf("mixed pair left on disk: sys=%q err=%v", string(got), err)
	}
}
