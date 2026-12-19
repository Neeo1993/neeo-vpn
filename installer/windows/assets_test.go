package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func testAntiDPIZip(t *testing.T, names ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, name := range names {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		gz := gzip.NewWriter(w)
		if _, err = gz.Write([]byte("payload-" + name)); err != nil {
			t.Fatal(err)
		}
		if err = gz.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestDriverReuseDuringUpgrade(t *testing.T) {
	pack, err := readAntiDPI(testAntiDPIZip(t, "neeo-probe-0.exe", "WinDivert.dll", driverName, "neeo-flow.lua"))
	if err != nil {
		t.Fatal(err)
	}
	if pack.driver.name != driverName || pack.library.name != libraryName || len(pack.files) != 2 {
		t.Fatal("driver must be separate")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, driverName)
	if _, err = pack.driver.install(dir); err != nil {
		t.Fatal(err)
	}
	// Keep a handle open across the upgrade. On all platforms check the file
	// identity too: a successful rename of identical bytes would still be a bug.
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		size, err := pack.driver.install(dir)
		if err != nil || size != before.Size() {
			t.Fatal("reusing driver", size, err)
		}
		if _, err = pack.library.install(dir); err != nil {
			t.Fatal(err)
		}
		if _, err = pack.installFiles(dir); err != nil {
			t.Fatal(err)
		}
		after, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, after) {
			t.Fatal("identical driver replaced", err)
		}
	}
	for _, name := range []string{"WinDivert.dll", "neeo-flow.lua", "neeo-probe-57.exe"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDriverMismatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, driverName)
	file := antiDPIFile{driverName, []byte("expected")}
	for _, bad := range []string{"tampered", "short", "expected-extra"} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := file.install(dir); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, file.data) {
			t.Fatal("different driver accepted", err)
		}
	}
}

func TestDriverPackageValidation(t *testing.T) {
	for _, names := range [][]string{{"other"}, {driverName}, {libraryName}, {driverName, libraryName, "windivert64.sys"}, {driverName, libraryName, "../bad"}} {
		if _, err := readAntiDPI(testAntiDPIZip(t, names...)); err == nil {
			t.Fatal("invalid package accepted", names)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, driverName)
	file := antiDPIFile{driverName, []byte("expected")}
	if err := os.WriteFile(path, file.data, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "other")
	if err := os.Symlink(path, link); err == nil {
		if ok, err := file.matches(link); ok || err == nil {
			t.Fatal("symlink accepted")
		}
	}
	if _, err := writeAsset(bytes.NewReader(file.data), dir); err == nil {
		t.Fatal("replaced directory")
	}
	if tmp, err := filepath.Glob(filepath.Join(filepath.Dir(dir), ".neeo-asset-*.tmp")); err != nil || len(tmp) > 0 {
		t.Fatal("temporary files left", tmp, err)
	}
}
