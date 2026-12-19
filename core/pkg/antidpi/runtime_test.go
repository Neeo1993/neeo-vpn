package antidpi

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDriverUpdateRecovery(t *testing.T) {
	const name = "WinDivert64.sys"
	payload := []byte("new driver")
	hashes := map[string]string{name: fmt.Sprintf("%x", sha256.Sum256(payload))}
	before, after := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	for _, test := range []struct {
		name, want                      string
		boot                            time.Time
		service, damaged, invalidTarget bool
	}{
		{"waiting", "reboot", before, true, false, false},
		{"read-only diagnostic", "repair", after, false, false, false},
		{"service retries after boot", "", after, true, false, false},
		{"wrong checksum", "repair", after, true, true, false},
		{"directory target", "repair", after, true, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			n := native(dir)
			dst := filepath.Join(dir, name)
			if test.invalidTarget {
				if err := os.Mkdir(dst, 0700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(dst, []byte("old driver"), 0600); err != nil {
				t.Fatal(err)
			}
			data := payload
			if test.damaged {
				data = []byte("unexpected payload")
			}
			if err := os.WriteFile(dst+pendingSuffix, data, 0600); err != nil {
				t.Fatal(err)
			}
			if got := n.checkDriverUpdate(hashes, test.boot, test.service); got != test.want {
				t.Fatal(got)
			}
			if test.want == "" {
				if !n.verify(name, hashes[name]) || n.checkDriverUpdate(hashes, after, true) != "" {
					t.Fatal("failed to restore")
				}
			} else if !test.invalidTarget {
				if b, e := os.ReadFile(dst); e != nil || string(b) != "old driver" {
					t.Fatal("overwritten", e)
				}
			}
		})
	}
}
