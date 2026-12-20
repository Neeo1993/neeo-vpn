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

// Only the two private staging names belong to setup. Removing a staged
// source also cancels a stale replacement on downgrade or uninstall.
func clearPending(dir string) error {
	for _, name := range []string{driverName, libraryName} {
		path := filepath.Join(dir, name+pendingSuffix)
		st, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return fmt.Errorf("%s: %w", path, os.ErrInvalid)
		}
		if err = os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

// The SYS can be replaced immediately even when a later DLL rename or
// scheduling request fails. Keep the prior SYS in memory only for this step.
func driverRollback(path string, incoming antiDPIFile) (func() error, error) {
	st, err := os.Lstat(path)
	missing := os.IsNotExist(err)
	var previous []byte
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
		previous, err = io.ReadAll(io.LimitReader(f, st.Size()+1))
		if err != nil {
			return nil, err
		}
		if int64(len(previous)) != st.Size() {
			return nil, os.ErrInvalid
		}
	}
	return func() error {
		// Never overwrite a file that has changed since our replacement.
		if same, err := incoming.matches(path); err != nil {
			return err
		} else if !same {
			return fmt.Errorf("%s: %w", path, os.ErrInvalid)
		}
		if missing {
			return os.Remove(path)
		}
		_, err := writeAsset(bytes.NewReader(previous), path)
		return err
	}, nil
}

// Resolve both WinDivert components before changing the client. Never queue
// deletion of the existing driver. A failed queue request must leave it usable.
func (u driverUpdate) install(dir string, pack antiDPIPackage) (total int64, err error) {
	if err = clearPending(dir); err != nil {
		return 0, err
	}
	var undo func() error
	defer func() {
		if err != nil {
			err = errors.Join(err, clearPending(dir))
			if undo != nil {
				if e := undo(); e != nil {
					err = errors.Join(err, fmt.Errorf("WinDivert rollback: %w", e))
				}
			}
		}
	}()
	deferred := false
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
		if !deferred && file.name == pack.driver.name {
			restore, e = driverRollback(dst, file)
			if e != nil {
				if !u.locked(e) {
					return 0, e
				}
				deferred = true
			}
		}
		if !deferred {
			if _, e = u.replace(file, dir); e == nil {
				undo = restore
				continue
			}
			// Failure to create/write our temporary file isn't a driver lock.
			var rename *os.LinkError
			if !errors.As(e, &rename) || rename.Op != "rename" || rename.New != dst || !u.locked(e) {
				return 0, e
			}
			if st, statErr := os.Lstat(dst); statErr != nil || !st.Mode().IsRegular() {
				return 0, e
			}
			deferred = true
		}
		src := dst + pendingSuffix
		if _, e = writeAsset(bytes.NewReader(file.data), src); e != nil {
			return 0, e
		}
		if ok, e := file.matches(src); e != nil {
			return 0, e
		} else if !ok {
			return 0, fmt.Errorf("%s: %w", src, os.ErrInvalid)
		}
		if e = u.schedule(src, dst); e != nil {
			return 0, fmt.Errorf("WinDivert (%s): %w", file.name, e)
		}
	}
	return total, nil
}
