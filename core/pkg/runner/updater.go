package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// ReleasesLatestAPIURL points to the public GitHub Releases API for Neeo VPN.
	ReleasesLatestAPIURL = "https://api.github.com/repos/Neeo1993/neeo-vpn/releases/latest"
	// ReleasesPageURL is the fallback human-readable releases page.
	ReleasesPageURL = "https://github.com/Neeo1993/neeo-vpn/releases"
)

// UpdateInfo describes the latest release check state exposed to the UI.
type UpdateInfo struct {
	Checking       bool   `json:"checking"`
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
