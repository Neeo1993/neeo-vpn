package antidpi

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

type native string

const pendingSuffix = ".neeo-pending"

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

// Only the service can retry a replacement missed by Windows at boot.
// Diagnostics are read-only. Never promote a staged file from a different
// build or operate on a path supplied by the UI or the user's configuration.
func (n native) checkDriverUpdate(hashes map[string]string, boot time.Time, recoverAtStartup bool) string {
	status := ""
	for _, name := range []string{"WinDivert64.sys", "WinDivert.dll"} {
		src := filepath.Join(string(n), name+pendingSuffix)
		st, err := os.Lstat(src)
		if os.IsNotExist(err) || n.verify(name, hashes[name]) {
			continue
		}
		if err != nil || !st.Mode().IsRegular() || !n.verify(name+pendingSuffix, hashes[name]) {
			return "repair"
		}
		if !st.ModTime().Before(boot) {
			status = "reboot"
			continue
		}
		if !recoverAtStartup {
			return "repair"
		}
		dst := filepath.Join(string(n), name)
		if info, e := os.Lstat(dst); !os.IsNotExist(e) && (e != nil || !info.Mode().IsRegular()) {
			return "repair"
		}
		if err := os.Rename(src, dst); err != nil {
			// A forward NTP clock jump can make the pending file appear older than
			// the computed boot time while the old driver is still locked in memory.
			if driverFileLocked(err) {
				status = "reboot"
				continue
			}
			return "repair"
		}
		if !n.verify(name, hashes[name]) {
			return "repair"
		}
	}
	return status
}
