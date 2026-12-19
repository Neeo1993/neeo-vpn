package main

import (
	"bytes"
	"errors"
	"fmt"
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

// Resolve both WinDivert components before changing the client. Never queue
// deletion of the existing driver. A failed queue request must leave it usable.
func (u driverUpdate) install(dir string, pack antiDPIPackage) (total int64, err error) {
	if err = clearPending(dir); err != nil {
		return 0, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, clearPending(dir))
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
		if !deferred {
			if _, e = u.replace(file, dir); e == nil {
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
