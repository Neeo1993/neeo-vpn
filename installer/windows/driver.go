package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type driverUpdate struct {
	active   func() bool
	replace  func(antiDPIFile, string) (int64, error)
	locked   func(error) bool
	schedule func(src, dst string) error
}

func rebootPending(dir string) bool {
	for _, name := range []string{driverName, libraryName} {
		if st, err := os.Lstat(filepath.Join(dir, name+pendingSuffix)); err == nil && st.Mode().IsRegular() {
			return true
		}
	}
	return false
}

// Do not move a live WinDivert file out of the way. It can become locked
// between querying SCM and the actual replacement.
func (tx *installTransaction) driverRollback(path string, incoming antiDPIFile) (func() error, error) {
	old := filepath.Join(tx.backup, incoming.name)
	st, err := os.Lstat(path)
	missing := os.IsNotExist(err)
	if !missing {
		if err != nil {
			return nil, err
		}
		if !st.Mode().IsRegular() || st.Size() > 32<<20 {
			return nil, os.ErrInvalid
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		n, err := writeAsset(io.LimitReader(f, st.Size()+1), old)
		if err != nil {
			return nil, err
		}
		if n != st.Size() {
			return nil, os.ErrInvalid
		}
	}
	return func() error {
		if same, err := incoming.matches(path); err != nil {
			return err
		} else if !same {
			return fmt.Errorf("%s: %w", path, os.ErrInvalid)
		}
		if missing {
			return os.Remove(path)
		}
		return renameRetry(old, path)
	}, nil
}

// A queued replacement references its source by name. Restore any older
// pending files on failure, or remove our new sources when none existed.
func (u driverUpdate) apply(tx *installTransaction, pack antiDPIPackage) (total int64, err error) {
	dir := tx.dir
	for _, name := range []string{driverName, libraryName} {
		if err := tx.save(name + pendingSuffix); err != nil {
			return 0, err
		}
	}
	stagePending := func(file antiDPIFile, dst string) error {
		src := dst + pendingSuffix
		if _, e := writeAsset(bytes.NewReader(file.data), src); e != nil {
			return e
		}
		if ok, e := file.matches(src); e != nil {
			return e
		} else if !ok {
			return fmt.Errorf("%s: %w", src, os.ErrInvalid)
		}
		if e := u.schedule(src, dst); e != nil {
			return fmt.Errorf("WinDivert (%s): %w", file.name, e)
		}
		return nil
	}
	deferred := false
	driverUndoIdx := -1
	var driverRestore func() error
	for _, file := range []antiDPIFile{pack.driver, pack.library} {
		dst := filepath.Join(dir, file.name)
		total += int64(len(file.data))
		same, e := file.matches(dst)
		if same {
			continue
		}
		if e != nil {
			// A share-exclusive handle can prevent even the comparison.
			st, statErr := os.Lstat(dst)
			if !u.locked(e) || statErr != nil || !st.Mode().IsRegular() {
				return 0, e
			}
			deferred = true
		}
		if !deferred {
			if st, e := os.Lstat(dst); e == nil && st.Mode().IsRegular() && u.active() {
				deferred = true
			}
		}
		var restore func() error
		if !deferred {
			restore, e = tx.driverRollback(dst, file)
			if e != nil {
				if !u.locked(e) {
					return 0, e
				}
				deferred = true
			}
		}
		if !deferred {
			if _, e = u.replace(file, dir); e == nil {
				if file.name == driverName {
					driverUndoIdx = len(tx.undo)
					driverRestore = restore
				}
				tx.undo = append(tx.undo, restore)
				continue
			}
			// Failure to create/write our temporary file isn't a driver lock.
			var rename *os.LinkError
			var pathErr *os.PathError
			isLockErr := (errors.As(e, &rename) && rename.Op == "rename" && rename.New == dst) ||
				(errors.As(e, &pathErr) && pathErr.Op == "open" && pathErr.Path == dst)
			if !isLockErr || !u.locked(e) {
				return 0, e
			}
			if st, statErr := os.Lstat(dst); statErr != nil || !st.Mode().IsRegular() {
				return 0, e
			}
			deferred = true
		}
		// Never leave a newly replaced WinDivert64.sys paired with a locked older WinDivert.dll.
		if file.name == libraryName && driverRestore != nil {
			if rErr := driverRestore(); rErr != nil {
				return 0, rErr
			}
			tx.undo[driverUndoIdx] = func() error { return nil }
			driverRestore = nil
			sysDst := filepath.Join(dir, pack.driver.name)
			if _, stErr := os.Lstat(sysDst); stErr == nil {
				if e := stagePending(pack.driver, sysDst); e != nil {
					return 0, e
				}
			}
		}
		if e := stagePending(file, dst); e != nil {
			return 0, e
		}
	}
	return total, nil
}
