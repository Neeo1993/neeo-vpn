package main

import (
	"errors"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"
)

// WinDivert may be shared. Only query its state, never stop the service.
// If SCM cannot answer, the result of the actual file replacement is decisive.
func winDivertActive() bool {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)
	name, _ := windows.UTF16PtrFromString("WinDivert")
	h, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE)
	}
	s := mgr.Service{Handle: h, Name: "WinDivert"}
	defer s.Close()
	st, err := s.Query()
	return err == nil && st.State != windows.SERVICE_STOPPED
}

func scheduleReplacement(src, dst string) error {
	from, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_DELAY_UNTIL_REBOOT|windows.MOVEFILE_REPLACE_EXISTING)
}

// Prune stale delete-on-reboot entries for dir (e.g. from a prior uninstall before
// reinstalling without rebooting) so smss.exe does not delete freshly installed files.
func clearPendingDeletes(dir string) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager`, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	vals, _, err := k.GetStringsValue("PendingFileRenameOperations")
	if err != nil || len(vals) < 2 {
		return
	}
	cleanDir := strings.ToLower(filepath.Clean(dir))
	prefix := cleanDir + `\`
	var kept []string
	changed := false
	for i := 0; i+1 < len(vals); i += 2 {
		src, dst := vals[i], vals[i+1]
		if dst == "" {
			norm := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(src, `!\??\`), `\??\`))
			norm = filepath.Clean(norm)
			if norm == cleanDir || strings.HasPrefix(norm, prefix) {
				changed = true
				continue
			}
		}
		kept = append(kept, src, dst)
	}
	if len(vals)%2 == 1 {
		kept = append(kept, vals[len(vals)-1])
	}
	if !changed {
		return
	}
	if len(kept) == 0 {
		_ = k.DeleteValue("PendingFileRenameOperations")
	} else {
		_ = k.SetStringsValue("PendingFileRenameOperations", kept)
	}
}

func restartNotice(dir string) string {
	if !rebootPending(dir) {
		return ""
	}
	if isEnglishWindowsUI() {
		return "\n\nRestart Windows to finish updating WinDivert and use AntiDPI. VPN is available now."
	}
	return "\n\nПерезагрузите Windows, чтобы завершить обновление WinDivert и включить AntiDPI. VPN уже доступен."
}
