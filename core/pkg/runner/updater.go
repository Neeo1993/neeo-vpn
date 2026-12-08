package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// ReleasesLatestAPIURL points to the public GitHub Releases API for Neeo VPN.
	ReleasesLatestAPIURL = "https://api.github.com/repos/Neeo1993/neeo-vpn/releases/latest"
	// ReleasesPageURL is the fallback human-readable releases page.
	ReleasesPageURL = "https://github.com/Neeo1993/neeo-vpn/releases"
	// RepoPageURL is the main GitHub repository page.
	RepoPageURL = "https://github.com/Neeo1993/neeo-vpn"
	// SupportBotURL is the official Telegram support bot for Neeo VPN.
	SupportBotURL = "https://t.me/neeo_vpn_support_bot"
)

func isAllowedExternalURL(u string) bool {
	u = strings.TrimSpace(u)
	return u == RepoPageURL || strings.HasPrefix(u, RepoPageURL+"/") || u == SupportBotURL
}

// UpdateInfo describes the latest release check state exposed to the UI.
type UpdateInfo struct {
	Checking       bool   `json:"checking"`
	Applying       bool   `json:"applying"`
	Available      bool   `json:"available"`
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version,omitempty"`
	ReleaseURL     string `json:"release_url,omitempty"`
	DownloadURL    string `json:"download_url,omitempty"`
	CheckedAt      string `json:"checked_at,omitempty"`
	Error          string `json:"error,omitempty"`
}

type githubReleaseResp struct {
	TagName string `json:"tag_name"`
	Name    string `json:"name"`
	HTMLURL string `json:"html_url"`
	Assets  []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func normalizeUpdateInterval(interval string) string {
	switch strings.ToLower(strings.TrimSpace(interval)) {
	case "weekly":
		return "weekly"
	case "monthly":
		return "monthly"
	default:
		return "daily"
	}
}

func updateIntervalDuration(interval string) time.Duration {
	switch normalizeUpdateInterval(interval) {
	case "weekly":
		return 7 * 24 * time.Hour
	case "monthly":
		return 30 * 24 * time.Hour
	default:
		return 24 * time.Hour
	}
}

// GetUpdateInfo returns a snapshot of the last update check result.
func (m *Manager) GetUpdateInfo() UpdateInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	info := m.updateInfo
	if info.CurrentVersion == "" {
		info.CurrentVersion = AppVersion
	}
	return info
}

// CheckForUpdates queries GitHub's latest release API and updates cached UpdateInfo.
func (m *Manager) CheckForUpdates(ctx context.Context) UpdateInfo {
	m.mu.Lock()
	if m.updateInfo.Applying {
		info := m.updateInfo
		m.mu.Unlock()
		return info
	}
	m.updateInfo.Checking = true
	m.updateInfo.CurrentVersion = AppVersion
	m.updateInfo.Error = ""
	m.mu.Unlock()

	info := fetchLatestRelease(ctx, nil, ReleasesLatestAPIURL, AppVersion)
	info.CheckedAt = time.Now().Format("02.01.2006 15:04")

	m.mu.Lock()
	m.updateInfo = info
	m.mu.Unlock()

	if info.Error != "" {
		m.orch.Logs().Ingest("WARN", "updater", "update check failed: "+info.Error)
	} else if info.Available {
		m.orch.Logs().Ingest("INFO", "updater", fmt.Sprintf("update available: v%s (current v%s)", info.LatestVersion, info.CurrentVersion))
	}
	return info
}

// ApplyUpdate downloads the latest neeo-vpn-setup.exe release asset, stops the VPN tunnel,
// launches silent in-place update (--update-dir), and terminates the current app so the installer
// replaces binaries and relaunches the new version automatically.
func (m *Manager) ApplyUpdate(ctx context.Context) error {
	info := m.GetUpdateInfo()
	if info.Applying {
		return errors.New("обновление уже выполняется")
	}
	if !info.Available || info.DownloadURL == "" {
		info = m.CheckForUpdates(ctx)
	}
	if info.Error != "" {
		return errors.New(info.Error)
	}
	if !info.Available {
		return errors.New("установлена последняя версия")
	}
	if info.DownloadURL == "" {
		return errors.New("в релизе не найден файл установщика")
	}

	m.mu.Lock()
	m.updateInfo.Applying = true
	m.updateInfo.Error = ""
	exitCB := m.onAppExit
	m.mu.Unlock()

	clearApplying := func(errMsg string) {
		m.mu.Lock()
		m.updateInfo.Applying = false
		m.updateInfo.Error = errMsg
		m.mu.Unlock()
	}

	safeVer := strings.Map(func(r rune) rune {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '.' || r == '-' {
			return r
		}
		return '_'
	}, info.LatestVersion)
	if safeVer == "" {
		safeVer = "latest"
	}

	// On Android, download the APK asset (if present) and hand off to the Android package installer.
	if m.IsAndroid() {
		m.mu.Lock()
		hooks := m.androidHooks
		m.mu.Unlock()
		if !strings.HasSuffix(strings.ToLower(info.DownloadURL), ".apk") {
			clearApplying("")
			if info.ReleaseURL != "" {
				m.OpenExternalURL(info.ReleaseURL)
			}
			return errors.New("в этом релизе нет APK-файла — открыта страница релиза")
		}
		apkPath := filepath.Join(m.dataDir, fmt.Sprintf("neeo-vpn-update-%s.apk", safeVer))
		if err := downloadAPKBinary(ctx, nil, info.DownloadURL, apkPath); err != nil {
			clearApplying(err.Error())
			return err
		}
		clearApplying("")
		if hooks != nil && hooks.InstallAPK != nil {
			return hooks.InstallAPK(apkPath)
		}
		return errors.New("установщик APK недоступен")
	}

	dstPath := filepath.Join(os.TempDir(), fmt.Sprintf("neeo-vpn-update-%s.exe", safeVer))
	m.orch.Logs().Ingest("INFO", "updater", fmt.Sprintf("downloading update v%s from %s", info.LatestVersion, info.DownloadURL))

	if err := downloadInstallerBinary(ctx, nil, info.DownloadURL, dstPath); err != nil {
		clearApplying(err.Error())
		return err
	}

	exePath, err := os.Executable()
	if err != nil {
		clearApplying(err.Error())
		return fmt.Errorf("не удалось определить путь приложения: %w", err)
	}
	installDir := filepath.Dir(exePath)

	// Stop active VPN cleanly before handing off to the updater
	_, _ = m.Stop()

	if err := launchSelfUpdateInstaller(dstPath, installDir); err != nil {
		clearApplying(err.Error())
		return err
	}

	m.orch.Logs().Ingest("INFO", "updater", "installer launched in update mode; restarting application")
	if exitCB != nil {
		go func() {
			time.Sleep(350 * time.Millisecond)
			exitCB()
		}()
	}
	return nil
}

func downloadInstallerBinary(ctx context.Context, client *http.Client, urlStr, dstPath string) error {
	dlCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, urlStr, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "NeeoVPN/"+AppVersion)

	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("ошибка загрузки обновления: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("ошибка загрузки обновления: HTTP %d", resp.StatusCode)
	}

	tmpPath := dstPath + ".part"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(f, io.LimitReader(resp.Body, 250<<20))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("прервана загрузка обновления: %w", copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}
	if n < 1<<20 {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("скачанный файл слишком мал (%d байт)", n)
	}
	// Verify Windows PE header ("MZ")
	hdr := make([]byte, 2)
	if rf, err := os.Open(tmpPath); err == nil {
		_, _ = io.ReadFull(rf, hdr)
		_ = rf.Close()
	}
	if hdr[0] != 'M' || hdr[1] != 'Z' {
		_ = os.Remove(tmpPath)
		return errors.New("скачанный файл не является корректным установщиком Windows")
	}
	return os.Rename(tmpPath, dstPath)
}

func downloadAPKBinary(ctx context.Context, client *http.Client, urlStr, dstPath string) error {
	dlCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, urlStr, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "NeeoVPN/"+AppVersion)

	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("ошибка загрузки APK: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("ошибка загрузки APK: HTTP %d", resp.StatusCode)
	}

	tmpPath := dstPath + ".part"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(f, io.LimitReader(resp.Body, 250<<20))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("прервана загрузка APK: %w", copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}
	if n < 1<<20 {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("скачанный APK слишком мал (%d байт)", n)
	}
	// Verify ZIP/APK header ("PK")
	hdr := make([]byte, 2)
	if rf, err := os.Open(tmpPath); err == nil {
		_, _ = io.ReadFull(rf, hdr)
		_ = rf.Close()
	}
	if hdr[0] != 'P' || hdr[1] != 'K' {
		_ = os.Remove(tmpPath)
		return errors.New("скачанный файл не является корректным APK")
	}
	return os.Rename(tmpPath, dstPath)
}

func fetchLatestRelease(ctx context.Context, client *http.Client, apiURL, currentVer string) UpdateInfo {
	info := UpdateInfo{
		CurrentVersion: normalizeVersionString(currentVer),
		ReleaseURL:     ReleasesPageURL,
	}

	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, apiURL, nil)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "NeeoVPN/"+info.CurrentVersion)

	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		info.Error = "нет связи с GitHub: " + err.Error()
		return info
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		info.LatestVersion = info.CurrentVersion
		return info
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		info.Error = fmt.Sprintf("GitHub API вернул HTTP %d", resp.StatusCode)
		return info
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		info.Error = err.Error()
		return info
	}

	var rel githubReleaseResp
	if err := json.Unmarshal(body, &rel); err != nil {
		info.Error = "ошибка ответа GitHub API: " + err.Error()
		return info
	}

	latest := normalizeVersionString(rel.TagName)
	if latest == "" {
		latest = normalizeVersionString(rel.Name)
	}
	info.LatestVersion = latest
	if rel.HTMLURL != "" {
		info.ReleaseURL = rel.HTMLURL
	}

	for _, a := range rel.Assets {
		low := strings.ToLower(a.Name)
		if runtime.GOOS == "android" {
			if strings.HasSuffix(low, ".apk") {
				info.DownloadURL = a.BrowserDownloadURL
				break
			}
			continue
		}
		if strings.Contains(low, "setup") && strings.HasSuffix(low, ".exe") {
			info.DownloadURL = a.BrowserDownloadURL
			break
		}
		if info.DownloadURL == "" && strings.HasSuffix(low, ".exe") {
			info.DownloadURL = a.BrowserDownloadURL
		}
	}

	info.Available = isNewerVersion(latest, info.CurrentVersion)
	return info
}

func normalizeVersionString(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	return v
}

// isNewerVersion returns true if candidate is strictly newer than current.
// Supports 2-part and 3-part versions (e.g. "0.5" == "0.5.0", "0.6" > "0.5.0", "0.5.1" > "0.5").
func isNewerVersion(candidate, current string) bool {
	cNums, cPre := splitVersion(candidate)
	curNums, curPre := splitVersion(current)
	if len(cNums) == 0 || len(curNums) == 0 {
		return false
	}
	n := len(cNums)
	if len(curNums) > n {
		n = len(curNums)
	}
	for i := 0; i < n; i++ {
		a, b := 0, 0
		if i < len(cNums) {
			a = cNums[i]
		}
		if i < len(curNums) {
			b = curNums[i]
		}
		if a != b {
			return a > b
		}
	}
	// Equal numeric core: stable release is newer than a pre-release (e.g. 0.5.0 > 0.5.0-rc1).
	if curPre != "" && cPre == "" {
		return true
	}
	if curPre == "" && cPre != "" {
		return false
	}
	return cPre > curPre
}

func splitVersion(v string) ([]int, string) {
	v = normalizeVersionString(v)
	if v == "" {
		return nil, ""
	}
	pre := ""
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		pre = v[idx+1:]
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	nums := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			return nil, ""
		}
		nums = append(nums, n)
	}
	return nums, pre
}
