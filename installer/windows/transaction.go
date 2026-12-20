package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Only setup-owned files participate. Keep both directories on the target
// volume so renames preserve file identities (including the probe hard links).
type installTransaction struct {
	dir, work, stage, backup string
	undo                     []func() error
	keep                     bool
}

func newTransaction(dir string) (*installTransaction, error) {
	work, err := os.MkdirTemp(dir, ".neeo-install-")
	if err != nil {
		return nil, err
	}
	tx := &installTransaction{dir: dir, work: work, stage: filepath.Join(work, "new"), backup: filepath.Join(work, "previous")}
	for _, path := range []string{tx.stage, tx.backup} {
		if err := os.Mkdir(path, 0700); err != nil {
			tx.cleanup()
			return nil, err
		}
	}
	return tx, nil
}

func (tx *installTransaction) cleanup() {
	if !tx.keep {
		_ = os.RemoveAll(tx.work)
	}
}

func (tx *installTransaction) rollback() error {
	var result error
	for i := len(tx.undo) - 1; i >= 0; i-- {
		result = errors.Join(result, tx.undo[i]())
	}
	if result != nil {
		tx.keep = true
		return fmt.Errorf("не удалось восстановить все файлы, резервная копия в %s: %w", tx.backup, result)
	}
	return nil
}

func renameRetry(from, to string) error {
	_, err := retryAsset(func() (int64, error) { return 0, os.Rename(from, to) })
	return err
}

// Move the previous entry aside before publishing the replacement. Register
// the undo immediately, including when publication itself subsequently fails.
func (tx *installTransaction) save(name string) error {
	path, old := filepath.Join(tx.dir, name), filepath.Join(tx.backup, name)
	st, err := os.Lstat(path)
	missing := os.IsNotExist(err)
	if !missing {
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return fmt.Errorf("%s: %w", path, os.ErrInvalid)
		}
		if err := renameRetry(path, old); err != nil {
			return err
		}
	}
	tx.undo = append(tx.undo, func() error {
		st, err := os.Lstat(path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil && !st.Mode().IsRegular() {
			return fmt.Errorf("%s: %w", path, os.ErrInvalid)
		}
		if !missing {
			return renameRetry(old, path)
		}
		if err == nil {
			return os.Remove(path)
		}
		return nil
	})
	return nil
}

type setupAssets struct {
	gzip  []antiDPIFile
	plain []antiDPIFile
	pack  antiDPIPackage
}

// Expand everything before interrupting the service. Only names from the
// embedded package may be promoted, never names discovered in a directory.
func (a setupAssets) prepare(dir string) ([]string, int64, error) {
	var names []string
	var total int64
	for _, f := range a.gzip {
		n, err := writeGzipAssetRetry(f.data, filepath.Join(dir, f.name))
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", f.name, err)
		}
		if n == 0 {
			return nil, 0, fmt.Errorf("%s: %w", f.name, os.ErrInvalid)
		}
		total += n
		names = append(names, f.name)
	}
	n, err := a.pack.installFiles(dir)
	if err != nil {
		return nil, 0, fmt.Errorf("AntiDPI: %w", err)
	}
	total += n
	for _, f := range a.pack.files {
		names = append(names, f.name)
		if f.name == "neeo-probe-0.exe" {
			for i := 1; i < probeCount; i++ {
				names = append(names, fmt.Sprintf("neeo-probe-%d.exe", i))
			}
		}
	}
	for _, f := range a.plain {
		if err := os.WriteFile(filepath.Join(dir, f.name), f.data, 0644); err != nil {
			return nil, 0, err
		}
		total += int64(len(f.data))
		names = append(names, f.name)
	}
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		key := strings.ToLower(name)
		if seen[key] || key == "data" || strings.HasSuffix(key, pendingSuffix) || !filepath.IsLocal(name) || filepath.Base(name) != name {
			return nil, 0, fmt.Errorf("%s: %w", name, os.ErrInvalid)
		}
		seen[key] = true
		st, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			return nil, 0, err
		}
		if !st.Mode().IsRegular() || st.Size() == 0 {
			return nil, 0, fmt.Errorf("%s: %w", name, os.ErrInvalid)
		}
	}
	return names, total, nil
}

type setupActions struct {
	driver      driverUpdate
	stop        func() (bool, error)
	closeClient func()
	start       func() error
	restart     func() error
}

func (a setupAssets) install(dir string, actions setupActions) (total int64, err error) {
	tx, err := newTransaction(dir)
	if err != nil {
		return 0, err
	}
	defer tx.cleanup()
	names, total, err := a.prepare(tx.stage)
	if err != nil {
		return 0, err
	}
	running, err := actions.stop()
	if err != nil {
		return 0, fmt.Errorf("остановка службы: %w", err)
	}
	defer func() {
		var committed configCleanupError
		if err == nil || errors.As(err, &committed) {
			return
		}
		var failed rollbackError
		if restore := tx.rollback(); restore != nil {
			// Never launch the service against a partial set of restored files.
			err = errors.Join(err, restore)
		} else if running && !errors.As(err, &failed) {
			err = errors.Join(err, actions.restart())
		}
	}()
	n, err := actions.driver.apply(tx, a.pack)
	if err != nil {
		return 0, fmt.Errorf("AntiDPI: %w", err)
	}
	actions.closeClient()
	for _, name := range names {
		if err := tx.save(name); err != nil {
			return 0, err
		}
		if err := renameRetry(filepath.Join(tx.stage, name), filepath.Join(dir, name)); err != nil {
			return 0, err
		}
	}
	if err := actions.start(); err != nil {
		return 0, err
	}
	return total + n, nil
}
