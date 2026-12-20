package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	probeCount    = 58
	driverName    = "WinDivert64.sys"
	libraryName   = "WinDivert.dll"
	pendingSuffix = ".neeo-pending"
)

type antiDPIFile struct {
	name string
	data []byte
}

type antiDPIPackage struct {
	driver, library antiDPIFile
	files           []antiDPIFile
}

// Validate and unpack the small AntiDPI bundle before stopping Neeo.
// The kernel driver must be handled first, regardless of ZIP order.
func readAntiDPI(data []byte) (antiDPIPackage, error) {
	var pack antiDPIPackage
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return pack, err
	}
	seen := map[string]bool{}
	for _, entry := range z.File {
		key := strings.ToLower(entry.Name)
		if seen[key] || !filepath.IsLocal(entry.Name) || filepath.Base(entry.Name) != entry.Name {
			return pack, os.ErrInvalid
		}
		seen[key] = true
		payload, err := readComponent(entry)
		if err != nil {
			return pack, fmt.Errorf("%s: %w", entry.Name, err)
		}
		file := antiDPIFile{entry.Name, payload}
		if strings.EqualFold(entry.Name, driverName) {
			pack.driver = file
		} else if strings.EqualFold(entry.Name, libraryName) {
			pack.library = file
		} else {
			pack.files = append(pack.files, file)
		}
	}
	if len(pack.driver.data) == 0 || len(pack.library.data) == 0 {
		return pack, os.ErrInvalid
	}
	return pack, nil
}

func readComponent(entry *zip.File) ([]byte, error) {
	r, err := entry.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}

// Loaded drivers can be readable but locked against replacement. Reuse
// only an ordinary file byte-identical to the embedded, unpacked payload.
func (a antiDPIFile) install(dir string) (int64, error) {
	dst := filepath.Join(dir, a.name)
	return retryAsset(func() (int64, error) {
		match, err := a.matches(dst)
		if err != nil {
			return 0, err
		}
		if match {
			return int64(len(a.data)), nil
		}
		return writeAsset(bytes.NewReader(a.data), dst)
	})
}

func (a antiDPIFile) matches(dst string) (bool, error) {
	st, err := os.Lstat(dst)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() {
		return false, fmt.Errorf("%s: %w", dst, os.ErrInvalid)
	}
	if st.Size() != int64(len(a.data)) {
		return false, nil
	}
	f, err := os.Open(dst)
	if err != nil {
		return false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, st.Size()+1))
	return bytes.Equal(data, a.data), err
}

func (p antiDPIPackage) installFiles(dir string) (int64, error) {
	var total int64
	for _, file := range p.files {
		n, err := file.install(dir)
		if err != nil {
			return 0, err
		}
		total += n
		if file.name != "neeo-probe-0.exe" {
			continue
		}
		// Each probe name selects exactly one profile. Prefer NTFS hard links.
		dst := filepath.Join(dir, file.name)
		base, err := os.Lstat(dst)
		if err != nil {
			return 0, err
		}
		for i := 1; i < probeCount; i++ {
			alias := antiDPIFile{fmt.Sprintf("neeo-probe-%d.exe", i), file.data}
			path := filepath.Join(dir, alias.name)
			if old, e := os.Lstat(path); e == nil && old.Mode().IsRegular() && os.SameFile(base, old) {
				continue
			}
			if err = os.Remove(path); err != nil && !os.IsNotExist(err) {
				return 0, err
			}
			if os.Link(dst, path) != nil {
				if _, err = alias.install(dir); err != nil {
					return 0, err
				}
				total += n
			}
		}
	}
	return total, nil
}

func writeGzipAssetRetry(gzData []byte, dstPath string) (int64, error) {
	return retryAsset(func() (int64, error) {
		zr, err := gzip.NewReader(bytes.NewReader(gzData))
		if err != nil {
			return 0, err
		}
		defer zr.Close()
		return writeAsset(zr, dstPath)
	})
}

func retryAsset(write func() (int64, error)) (int64, error) {
	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		n, err := write()
		if err == nil {
			return n, nil
		}
		lastErr = err
		if attempt < 5 {
			time.Sleep(350 * time.Millisecond)
		}
	}
	return 0, lastErr
}

func writeAsset(src io.Reader, dstPath string) (int64, error) {
	f, err := os.CreateTemp(filepath.Dir(dstPath), ".neeo-asset-*.tmp")
	if err != nil {
		return 0, err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	n, err := io.Copy(f, src)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return 0, err
	}
	if err = os.Rename(tmp, dstPath); err != nil {
		return 0, err
	}
	return n, nil
}
