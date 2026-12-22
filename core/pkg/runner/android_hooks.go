package runner

import (
	"context"
	"strings"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
)

const (
	presetConfRuNetURL    = "https://codeberg.org/Neeo/RU-NET/raw/branch/main/RU-NET_Conf.conf"
	presetConfRuAllVPNURL = "https://codeberg.org/Neeo/RU-NET/raw/branch/main/RU-NET_Conf_allVPN.conf"
	presetCountryMMDBURL  = "https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-Country.mmdb"
	presetASNMMDBURL      = "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/GeoLite2-ASN.mmdb"
)

// AndroidAppInfo describes an installed Android application for per-app Split Tunneling.
type AndroidAppInfo struct {
	PackageName string `json:"package_name"`
	Label       string `json:"label"`
	System      bool   `json:"system"`
}

// AndroidHooks bridges Manager to Android's VpnService, PackageManager, and OS settings.
type AndroidHooks struct {
	TV                               bool
	GetSystemDNS                     func() string
	BeforeStart                      func(ctx context.Context) error
	AfterStop                        func()
	OpenExternalURL                  func(u string)
	ListApps                         func() ([]AndroidAppInfo, error)
	InstallAPK                       func(apkPath string) error
	IsIgnoringBatteryOptimizations   func() bool
	RequestIgnoreBatteryOptimization func()
}

// Orchestrator returns the underlying dual-core engine Orchestrator (used by platform bridges).
func (m *Manager) Orchestrator() *engine.Orchestrator {
	return m.orch
}

// SetAndroidHooks activates Android mode and wires native Android platform callbacks.
// On first launch (when no config profiles exist yet), it seeds the public RF presets
// and GeoLite2 URLs automatically so the mobile app works out of the box.
func (m *Manager) SetAndroidHooks(h *AndroidHooks) {
	m.mu.Lock()
	m.androidMode = h != nil
	m.androidHooks = h
	needSeed := h != nil && len(m.cfg.Configs) == 0 && strings.TrimSpace(m.cfg.CountryMMDBURL) == ""
	m.mu.Unlock()

	if needSeed {
		m.SeedRFPresets()
		go m.prefetchUnloadedPresets()
	}
}

// IsAndroid reports whether Manager is running inside the Android app runtime.
func (m *Manager) IsAndroid() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.androidMode
}

// IsAndroidTV reports whether Manager is running inside the Android TV flavor.
func (m *Manager) IsAndroidTV() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.androidHooks != nil && m.androidHooks.TV
}

// OpenExternalURL opens an allowlisted URL via the Android Intent bridge or desktop browser.
func (m *Manager) OpenExternalURL(u string) {
	m.mu.Lock()
	h := m.androidHooks
	m.mu.Unlock()
	if h != nil && h.OpenExternalURL != nil {
		h.OpenExternalURL(u)
		return
	}
	tryOpenBrowser(u)
}

// ListAndroidApps returns installed Android applications (empty slice on non-Android platforms).
func (m *Manager) ListAndroidApps() ([]AndroidAppInfo, error) {
	m.mu.Lock()
	h := m.androidHooks
	m.mu.Unlock()
	if h == nil || h.ListApps == nil {
		return []AndroidAppInfo{}, nil
	}
	return h.ListApps()
}

// IsAndroidBatteryUnrestricted reports whether Android battery optimization is disabled for Neeo VPN.
func (m *Manager) IsAndroidBatteryUnrestricted() bool {
	m.mu.Lock()
	h := m.androidHooks
	m.mu.Unlock()
	if h == nil || h.IsIgnoringBatteryOptimizations == nil {
		return false
	}
	return h.IsIgnoringBatteryOptimizations()
}

// RequestAndroidBatteryUnrestricted opens the Android system prompt to disable battery optimization.
func (m *Manager) RequestAndroidBatteryUnrestricted() bool {
	m.mu.Lock()
	h := m.androidHooks
	m.mu.Unlock()
	if h == nil || h.RequestIgnoreBatteryOptimization == nil {
		return false
	}
	h.RequestIgnoreBatteryOptimization()
	return true
}

func effectiveRoutingMode(st engine.StatusSnapshot, cfg UserConfig) string {
	if st.State == engine.StateConnected && st.RoutingMode != "" {
		return st.RoutingMode
	}
	return strings.ToLower(strings.TrimSpace(cfg.RoutingMode))
}

// WidgetRoute returns the applied route without user-defined profile names.
func WidgetRoute(st engine.StatusSnapshot, cfg UserConfig) string {
	if st.RoutingMode == "antidpi" {
		return "antidpi"
	}
	return effectiveRoutingMode(st, cfg)
}

// ActiveRouteLabel returns the human-readable routing label for tray/notification widgets:
// "PROXY", "DIRECT", or the active config profile name when in CONFIG mode.
func ActiveRouteLabel(st engine.StatusSnapshot, cfg UserConfig) string {
	if st.RoutingMode == "antidpi" {
		return "AntiDPI"
	}
	mode := effectiveRoutingMode(st, cfg)
	switch mode {
	case "proxy":
		return "PROXY"
	case "direct":
		return "DIRECT"
	default:
		if st.State == engine.StateConnected && st.ActiveConfName != "" {
			return st.ActiveConfName
		}
		for _, c := range cfg.Configs {
			if c.ID == cfg.ActiveConfigID && strings.TrimSpace(c.Name) != "" {
				return strings.TrimSpace(c.Name)
			}
		}
		if len(cfg.Configs) > 0 && strings.TrimSpace(cfg.Configs[0].Name) != "" {
			return strings.TrimSpace(cfg.Configs[0].Name)
		}
		if name := strings.TrimSpace(st.ActiveConfName); name != "" && !strings.EqualFold(name, "proxy") && !strings.EqualFold(name, "direct") {
			return name
		}
		return "CONFIG"
	}
}

// SeedRFPresets adds the public RU-NET routing presets and GeoLite2 URLs without touching user data.
func (m *Manager) SeedRFPresets() {
	m.mu.Lock()
	defer m.mu.Unlock()

	presets := []ConfigProfile{
		{ID: "preset-ru-net", Name: "RU-NET", Source: presetConfRuNetURL},
		{ID: "preset-ru-net-allvpn", Name: "RU-NET allVPN", Source: presetConfRuAllVPNURL},
	}
	existing := map[string]bool{}
	for _, c := range m.cfg.Configs {
		if s := strings.TrimSpace(c.Source); s != "" {
			existing[s] = true
		}
	}
	changed := false
	for _, p := range presets {
		if !existing[p.Source] {
			m.cfg.Configs = append(m.cfg.Configs, p)
			changed = true
		}
	}
	if m.cfg.ActiveConfigID == "" && len(m.cfg.Configs) > 0 {
		m.cfg.ActiveConfigID = m.cfg.Configs[0].ID
		changed = true
	}
	if m.cfg.RoutingMode == "" || m.cfg.RoutingMode == string(compiler.RoutingModeProxy) {
		m.cfg.RoutingMode = string(compiler.RoutingModeConfig)
		changed = true
	}
	if strings.TrimSpace(m.cfg.CountryMMDBURL) == "" {
		m.cfg.CountryMMDBURL = presetCountryMMDBURL
		changed = true
	}
	if strings.TrimSpace(m.cfg.ASNMMDBURL) == "" {
		m.cfg.ASNMMDBURL = presetASNMMDBURL
		changed = true
	}
	if changed {
		_ = m.saveConfigLocked()
	}
}
