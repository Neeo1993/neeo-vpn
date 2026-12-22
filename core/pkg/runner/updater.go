package runner

import (
	"context"
	"crypto/ed25519"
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
	"sync"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/release"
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
	file           release.File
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

// Update checks and installation share one reservation. Never hold this lock
// during a download, an OS callback or a manager transaction.
type updateManager struct {
	updateMu   sync.Mutex
	updateInfo UpdateInfo
}

func (u *updateManager) beginUpdate(apply bool) (UpdateInfo, bool) {
	u.updateMu.Lock()
	defer u.updateMu.Unlock()
	info := u.updateInfo
	if info.Applying || info.Checking {
		return info, false
	}
	if apply {
		u.updateInfo.Applying = true
	} else {
		u.updateInfo.Checking = true
		u.updateInfo.CurrentVersion = AppVersion
		u.updateInfo.Error = ""
	}
	return info, true
}
func (u *updateManager) finishUpdate(info UpdateInfo) {
	u.updateMu.Lock()
	defer u.updateMu.Unlock()
	u.updateInfo = info
}

// GetUpdateInfo returns a snapshot of the last update check result.
func (m *Manager) GetUpdateInfo() UpdateInfo {
	m.updateMu.Lock()
	defer m.updateMu.Unlock()
	info := m.updateInfo
	if info.CurrentVersion == "" {
		info.CurrentVersion = AppVersion
	}
	return info
}

// CheckForUpdates only offers a package authenticated by an embedded key.
func (m *Manager) CheckForUpdates(ctx context.Context) UpdateInfo {
	info, ok := m.beginUpdate(false)
	if !ok {
		return info
	}
	info = m.fetchUpdate(ctx, nil, ReleasesLatestAPIURL, AppVersion)
	info.CheckedAt = time.Now().Format("02.01.2006 15:04")
	m.finishUpdate(info)
	if info.Error != "" {
		m.orch.Logs().Ingest("WARN", "updater", info.Error)
	}
	return info
}

func (m *Manager) ApplyUpdate(ctx context.Context) error {
	return m.applyUpdate(ctx, nil)
}

func (m *Manager) applyUpdate(ctx context.Context, client *http.Client) (err error) {
	info, ok := m.beginUpdate(true)
	if !ok {
		return errors.New("проверка или установка обновления уже выполняется")
	}
	m.mu.Lock()
	hooks, exit := m.androidHooks, m.onAppExit
	m.mu.Unlock()
	handedOff := false
	defer func() {
		info.Applying = handedOff && hooks == nil
		if err != nil {
			info.Error = err.Error()
		}
		m.finishUpdate(info)
	}()
	if !info.Available || info.Error != "" {
		info = m.fetchUpdate(ctx, client, ReleasesLatestAPIURL, AppVersion)
	}
	if info.Error != "" {
		return errors.New(info.Error)
	}
	if !info.Available || !isNewerVersion(info.LatestVersion, AppVersion) {
		return errors.New("нет более новой версии")
	}
	expected := release.WindowsName
	if hooks != nil {
		expected = release.AndroidName
		if hooks.TV {
			expected = release.TVName
		}
	}
	if info.file.Name != expected {
		return errors.New("пакет не соответствует платформе")
	}

	var dir string
	cleanupStaleUpdateDirs(m.dataDir, hooks != nil)
	if hooks != nil {
		if hooks.InstallAPK == nil {
			return errors.New("установщик APK недоступен")
		}
		dir, err = os.MkdirTemp(m.dataDir, "update-")
	} else {
		dir, err = windowsUpdateDir()
	}
	if err != nil {
		return err
	}
	defer func() {
		if !handedOff {
			_ = os.RemoveAll(dir)
		}
	}()
	path := filepath.Join(dir, info.file.Name)
	if err = downloadVerified(ctx, client, info.DownloadURL, path, info.file); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if hooks != nil {
		err = hooks.InstallAPK(path)
		handedOff = err == nil
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// The installer stops the service. Only stop a live client after a successful
	// handoff, so a failed launch (including cancelled UAC) leaves the VPN running.
	if err = launchVerified(path, filepath.Dir(exe), info.file); err != nil {
		return err
	}
	handedOff = true
	_, _ = m.Stop()
	if exit != nil {
		time.AfterFunc(350*time.Millisecond, exit)
	}
	return nil
}

func updateResponse(ctx context.Context, client *http.Client, addr string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.Host != "github.com" || req.URL.User != nil {
		return nil, errors.New("недопустимый адрес обновления")
	}
	req.Header.Set("User-Agent", "NeeoVPN/"+AppVersion)
	req.Header.Set("Accept-Encoding", "identity")
	var hc http.Client
	if client != nil {
		hc = *client
	}
	hc.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		h := r.URL.Hostname()
		if len(via) > 5 || r.URL.Scheme != "https" || r.URL.User != nil || r.URL.Port() != "" || !(h == "github.com" || strings.HasSuffix(h, ".githubusercontent.com")) {
			return errors.New("недопустимое перенаправление")
		}
		return nil
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, errors.New("ошибка загрузки обновления с GitHub")
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Range") != "" {
		resp.Body.Close()
		return nil, fmt.Errorf("неполный ответ сервера обновлений (HTTP %d)", resp.StatusCode)
	}
	return resp, nil
}

func downloadVerified(ctx context.Context, client *http.Client, addr, path string, file release.File) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	resp, err := updateResponse(ctx, client, addr)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.ContentLength > 0 && resp.ContentLength != file.Size {
		return errors.New("неверный размер обновления")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = file.Inspect(resp.Body, f)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func signedAsset(ctx context.Context, client *http.Client, rel githubReleaseResp, version, platform, arch string, keys []ed25519.PublicKey) (release.File, string, error) {
	var empty release.File
	base := ReleasesPageURL + "/download/" + rel.TagName + "/"
	asset := func(name string) (string, error) {
		var addr string
		for _, a := range rel.Assets {
			if a.Name != name {
				continue
			}
			if addr != "" || a.BrowserDownloadURL != base+name {
				return "", errors.New("неоднозначный файл релиза: " + name)
			}
			addr = a.BrowserDownloadURL
		}
		if addr == "" {
			return "", errors.New("в релизе отсутствует " + name)
		}
		return addr, nil
	}
	read := func(name string, limit int64) ([]byte, error) {
		addr, err := asset(name)
		if err != nil {
			return nil, err
		}
		resp, err := updateResponse(ctx, client, addr)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		return io.ReadAll(io.LimitReader(resp.Body, limit+1))
	}
	manifestName, signatureName, verify := release.ManifestName, release.SignatureName, release.Verify
	if platform == "android-tv" || platform == "android" && arch == release.UniversalARM {
		manifestName, signatureName, verify = release.MobileManifest, release.MobileSignature, release.VerifyMobile
	}
	raw, err := read(manifestName, release.MaxManifest)
	if err != nil {
		return empty, "", err
	}
	sig, err := read(signatureName, release.MaxSignature)
	if err != nil {
		return empty, "", err
	}
	manifest, err := verify(raw, sig, version, keys)
	if err != nil {
		return empty, "", err
	}
	for _, f := range manifest.Files {
		if f.Platform == platform && f.Arch == arch {
			url, err := asset(f.Name)
			return f, url, err
		}
	}
	return empty, "", errors.New("нет пакета для этой платформы")
}

func (m *Manager) fetchUpdate(ctx context.Context, client *http.Client, apiURL, currentVer string) UpdateInfo {
	m.mu.Lock()
	hooks := m.androidHooks
	m.mu.Unlock()
	if hooks == nil {
		return fetchLatestRelease(ctx, client, apiURL, currentVer)
	}
	platform := "android"
	if hooks.TV {
		platform = "android-tv"
	}
	return checkRelease(ctx, client, apiURL, currentVer, platform, release.UniversalARM, release.TrustedKeys())
}

func fetchLatestRelease(ctx context.Context, client *http.Client, apiURL, currentVer string) UpdateInfo {
	return checkRelease(ctx, client, apiURL, currentVer, runtime.GOOS, runtime.GOARCH, release.TrustedKeys())
}
func checkRelease(ctx context.Context, client *http.Client, apiURL, currentVer, platform, arch string, keys []ed25519.PublicKey) UpdateInfo {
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
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Range") != "" {
		info.Error = fmt.Sprintf("GitHub API вернул HTTP %d", resp.StatusCode)
		return info
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if err != nil {
		info.Error = err.Error()
		return info
	}
	if len(body) > 2<<20 {
		info.Error = "ответ GitHub API слишком велик"
		return info
	}

	var rel githubReleaseResp
	if err := json.Unmarshal(body, &rel); err != nil {
		info.Error = "ошибка ответа GitHub API: " + err.Error()
		return info
	}

	latest := normalizeVersionString(rel.TagName)
	if !release.ValidVersion(latest) || rel.TagName != "v"+latest && rel.TagName != latest {
		info.Error = "неверный тег версии обновления"
		return info
	}
	info.LatestVersion = latest
	if !isNewerVersion(latest, info.CurrentVersion) {
		return info
	}
	info.ReleaseURL = ReleasesPageURL + "/tag/" + rel.TagName
	info.file, info.DownloadURL, err = signedAsset(reqCtx, client, rel, latest, platform, arch, keys)
	if err != nil {
		info.Error = "Обновление не подтверждено. " + err.Error()
		return info
	}
	info.Available = true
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
	// Local Android X.Y.Z.N builds precede the matching stable X.Y.Z.
	// Compare their sequence numerically without accepting four-part release tags.
	if len(nums) == 4 && pre == "" && nums[3] > 0 && nums[3] < 999 {
		return nums[:3], fmt.Sprintf("test.%03d", nums[3])
	}
	return nums, pre
}

func cleanupStaleUpdateDirs(dataDir string, android bool) {
	cutoff := time.Now().Add(-15 * time.Minute)
	if android {
		if dataDir == "" {
			return
		}
		entries, err := os.ReadDir(dataDir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if !e.IsDir() || !strings.HasPrefix(e.Name(), "update-") {
				continue
			}
			info, err := e.Info()
			if err == nil && info.ModTime().Before(cutoff) {
				_ = os.RemoveAll(filepath.Join(dataDir, e.Name()))
			}
		}
		return
	}
	tmp := os.TempDir()
	entries, err := os.ReadDir(tmp)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "neeo-") {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.ModTime().Before(cutoff) {
			continue
		}
		dir := filepath.Join(tmp, e.Name())
		// Only remove directories created by ApplyUpdate (empty or containing neeo-vpn-setup.exe).
		if _, err := os.Stat(filepath.Join(dir, release.WindowsName)); err == nil {
			_ = os.RemoveAll(dir)
		}
	}
}
